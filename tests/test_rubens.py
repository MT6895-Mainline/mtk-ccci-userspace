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
    def test_optional_speech_port_reserved_before_app_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = sandbox(Path(tmp))
        ports = md["EXTRA_PORTS"]
        self.assertIn("/dev/ccci_aud", ports)
        with patch.dict(os.environ, MTK_CCCI_BOARD="rubens", MTK_CCCI_SPEECH="1"):
            with patch.object(os.path, "exists", return_value=False):
                self.assertEqual(md["owner_extra_ports"](),
                                 [p for p in ports if p != "/dev/ccci_aud"])
            os.environ["MTK_CCCI_BOARD"] = "qqcandy"
            self.assertEqual(md["owner_extra_ports"](), ports)
            os.environ["MTK_CCCI_BOARD"] = "rubens"
            del os.environ["MTK_CCCI_SPEECH"]
            self.assertEqual(md["owner_extra_ports"](), ports)

    def test_md_idle_before_first_start_and_after_stop(self):
        with (patch.object(Path, "read_text", side_effect=[
                "md1:0 | md2:n/a\n", "md1:7 | md2:n/a\n", "md1:1 | md2:n/a\n"]),
              patch.object(owner.time, "sleep") as sleep):
            owner.rubens_wait_idle()
            owner.rubens_wait_idle()
            sleep.assert_called_once()

    def test_md_refuses_busy_stuck_or_unknown_states(self):
        with (patch.object(Path, "read_text") as boot,
              patch.object(owner.time, "sleep") as sleep):
            for raw in ("md1:2", "md1:3", "md1:4", "md1:5", "md1:6", "md1:10",
                        "", "md1:n/a", "md2:1", "md1:1 extra", "md2:0 | md1:1"):
                boot.return_value = raw
                with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                    owner.rubens_wait_idle()
            boot.return_value = "md1:7"
            with patch.object(owner.time, "monotonic", side_effect=[0, 4]), self.assertRaises(RuntimeError):
                owner.rubens_wait_idle()
            sleep.assert_not_called()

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
