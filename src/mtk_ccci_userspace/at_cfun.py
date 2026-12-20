#!/usr/bin/env python3
"""Wait for MD1, enable its radio, then release the AT port to ModemManager."""
import os
from pathlib import Path
import select
import sys
import time
import tty

DEV = os.environ.get("MTK_CCCI_AT_TTY", "/dev/ttyCCCI0")
BOOT = os.environ.get("MTK_CCCI_BOOT_NODE", "/sys/kernel/ccci/boot")


def wait_ready(rubens):
    deadline = time.monotonic() + (60 if rubens else 240)
    while time.monotonic() < deadline:
        try:
            state = Path(BOOT).read_text().split("|")[0].strip()
        except OSError:
            if rubens:
                raise
            state = ""
        if state == "md1:4":
            return True
        if rubens and state not in {"md1:0", "md1:1", "md1:2", "md1:3"}:
            raise RuntimeError(f"MD1 startup failed ({state})")
        time.sleep(0.25 if rubens else 1)
    if rubens:
        raise RuntimeError("MD1 handshake timed out")
    return False


def at(fd, cmd, wait=3.0):
    os.write(fd, cmd)
    out = b""
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.25)
        if not readable:
            continue
        try:
            data = os.read(fd, 4096)
        except BlockingIOError:
            continue
        if not data:
            break
        out += data
        if b"OK" in out or b"ERROR" in out:
            break
    return out.decode("latin1").replace("\r", "").strip()


def main():
    rubens = os.environ.get("MTK_CCCI_BOARD") == "rubens"
    if not rubens and not os.path.exists(DEV):
        return 0
    if not wait_ready(rubens):
        print("at-cfun: MD1 handshake timed out", file=sys.stderr)
        return 0

    end = b"\r" if rubens else b"\r\n"
    fd = os.open(DEV, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(fd)
        if "+CFUN: 1" not in at(fd, b"AT+CFUN?" + end):
            if "OK" not in at(fd, b"AT+CFUN=1" + end, wait=10):
                raise RuntimeError("MD1 rejected radio activation")

        # Only the Pearl reference profile overrides the firmware RAT selection.
        rat = os.environ.get("MTK_CCCI_RAT", "15")
        if not rubens and rat and rat != "0":
            if "OK" not in at(fd, b"AT+ERAT=" + rat.encode() + end, wait=8):
                print("at-cfun: RAT selection rejected", file=sys.stderr)

        for _ in range(10 if rubens else 20):
            status = at(fd, b"AT+CPIN?" + end)
            if "+CPIN: READY" in status:
                break
            # ModemManager handles a missing or PIN-locked SIM.
            if rubens and ("+CPIN:" in status or "SIM not inserted" in status):
                break
            time.sleep(1)
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as exc:
        sys.exit(f"at-cfun: {exc}")
