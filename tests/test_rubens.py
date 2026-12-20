"""Offline tests for the Rubens launcher and radio handoff."""
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from test_launcher import owner
from test_pearl_bringup import _load
from test_fs_contract import request, sandbox
from test_rpc_sar import frame, rpc_sar


class RubensTests(unittest.TestCase):
    def test_slot_is_required(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(owner, "DT", Path(tmp)):
            chosen = Path(tmp) / "chosen"
            chosen.mkdir()
            slot = chosen / "xiaomi,boot-slot"
            for raw in (b"", b"a", b"c\0", b"a\0b\0"):
                slot.write_bytes(raw)
                with self.assertRaises(RuntimeError):
                    owner.boot_slot()
            for suffix in ("a", "b"):
                slot.write_bytes(suffix.encode() + b"\0")
                self.assertEqual(owner.boot_slot(), suffix)

    def test_read_only_sources(self):
        devices = {}

        def mount(argv, check):
            self.assertTrue(check)
            self.assertIn("ro,noload,nodev,nosuid,noexec", argv)
            devices[argv[-1]] = argv[-2]

        def findmnt(argv):
            target = argv[-1]
            return json.dumps({"filesystems": [{"target": str(target),
                                "source": str(devices[target]), "options": "ro,norecovery"}]})

        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(owner, "RUN", Path(tmp)),
              patch.object(Path, "is_block_device", return_value=True),
              patch.object(owner.subprocess, "run", side_effect=mount),
              patch.object(owner.subprocess, "check_output", side_effect=findmnt),
              patch.dict(os.environ, {})):
            owner.rubens_mount_sources("b")
            self.assertEqual({p.name for p in devices.values()},
                             {"nvdata", "protect1", "protect2", "nvcfg", "mcf_ota_b"})
            self.assertEqual(Path(os.environ["MDINIT_OVERLAY_ROOT"]), Path(tmp) / "overlay")
            self.assertTrue(Path(os.environ["MTK_CCCI_PROPERTY_TABLE"]).is_file())

    def test_check_does_not_start_md(self):
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(owner, "RUN", Path(tmp)),
              patch.dict(os.environ, MTK_CCCI_BOARD="rubens"),
              patch.object(os, "geteuid", return_value=0),
              patch.object(os, "umask"),
              patch.object(owner, "rubens_preflight", return_value="a"),
              patch.object(owner, "rubens_mount_sources") as mounts,
              patch.object(os, "execv") as execute):
            self.assertEqual(owner.main(["--check"]), 0)
            mounts.assert_called_once_with("a")
            execute.assert_not_called()

    def test_radio_only_after_ready(self):
        radio = _load("at_cfun")
        with (patch.dict(os.environ, MTK_CCCI_BOARD="rubens"),
              patch.object(Path, "read_text", return_value="md1:5 | md2:n/a") as state,
              patch.object(os, "open", return_value=12) as port,
              patch.object(os, "close") as close,
              patch.object(radio.tty, "setraw"),
              patch.object(radio, "at", side_effect=["+CFUN: 0", "OK", "+CME ERROR: SIM not inserted"]) as send):
            with self.assertRaises(RuntimeError):
                radio.main()
            port.assert_not_called()
            state.return_value = "md1:4 | md2:n/a"
            self.assertEqual(radio.main(), 0)
            self.assertEqual([c.args[1] for c in send.call_args_list],
                             [b"AT+CFUN?\r", b"AT+CFUN=1\r", b"AT+CPIN?\r"])
            close.assert_called_once_with(12)

    def test_locked_sim_keeps_firmware_rat(self):
        radio = _load("at_cfun")
        with (patch.dict(os.environ, MTK_CCCI_BOARD="rubens", MTK_CCCI_RAT="15"),
              patch.object(Path, "read_text", return_value="md1:4 | md2:n/a"),
              patch.object(os, "open", return_value=12),
              patch.object(os, "close") as close,
              patch.object(radio.tty, "setraw"),
              patch.object(radio, "at", side_effect=["+CFUN: 1", "+CPIN: SIM PIN"]) as send):
            self.assertEqual(radio.main(), 0)
            self.assertEqual([c.args[1] for c in send.call_args_list],
                             [b"AT+CFUN?\r", b"AT+CPIN?\r"])
            close.assert_called_once_with(12)

    def test_fs_dispatch_responses(self):
        with tempfile.TemporaryDirectory() as tmp:
            fs = sandbox(Path(tmp))
            replies = []
            fs["send_reply"] = lambda msg, op: replies.append(msg)
            fs["handle_one"](request(fs["FS_OP_UNLOCK_ALL"], []))
            fs["handle_one"](request(0x10FF, []))
            fs["handle_one"](request(0x2000, []))
            fs["handle_one"](b"short")
            self.assertEqual([struct.unpack_from("<i", r, 28)[0] for r in replies],
                             [1, fs["FS_PARAM_ERROR"]])

    def test_rpc_reader_keeps_payloads_out_of_logs(self):
        query = frame(rpc_sar.QUERY_PROP, [b"private.property\0"])
        replies, messages = [], []

        def write(fd, reply):
            replies.append(reply)
            return len(reply)

        with (patch.object(rpc_sar, "_property_get", return_value="private-value"),
              patch.object(os, "read", side_effect=[query, b""]),
              patch.object(os, "write", side_effect=write)):
            rpc_sar.rpc_reader(12, messages.append)
        self.assertIn(b"private-value", replies[0])
        for value in ("private", query.hex(), replies[0].hex()):
            self.assertNotIn(value, "\n".join(messages))


if __name__ == "__main__":
    unittest.main()
