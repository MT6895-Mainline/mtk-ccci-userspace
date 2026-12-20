# MTK CCCI Userspace

Userspace support for bringing up a MediaTek MT6895 modem over Linux CCCI.

This repository uses Qualcomm's separate remote-filesystem daemon and
ModemManager integration as a layering reference. Protocols and ownership
are not identical: this experimental owner also starts MD and retains its
monitor descriptor. It is not a port of Qualcomm rmtfs.

## Scope

- CCCI modem-owner lifecycle.
- CCCI FS request/reply handling with isolated overlay storage.
- Kernel-routed RPC handlers whose behavior is independently verified.
- systemd integration examples and protocol tests.

The ModemManager `mtk-soc` plugin is maintained separately. The modem firmware,
vendor Android libraries, NV data, COW snapshots, device logs, and credentials
are intentionally excluded.

## Redmi K50 (Rubens)

The `mt6895-xiaomi-rubens` branch includes the Rubens profile. The distro
packages the owner alongside the matching `kernel.release` and starts both
entry points with `MTK_CCCI_BOARD=rubens`.

- `start_owner.py` verifies the LK slot and modem status, takes the owner lock
  and mounts protected partitions with `ro,noload` in a private mount namespace.
  Writes go under `/run/mtk-ccci`. The same process then runs `mdinit.py`.
- `at_cfun.py` waits for MD1 READY and enables the radio. ModemManager takes
  over the AT port after the helper exits. Rubens keeps the firmware RAT setting.

The `rubens-distro` project supplies the systemd units and the udev rules.
Use the matching `mt6895-xiaomi-rubens` branch of `modemmanager-mtk-soc`.

## Pearl reference

The original Pearl integration includes the AT bring-up (`at_cfun.py`),
mobile-data bring-up (`data_up.py`, MTK ccmni + PDP, not PPP), ModemManager
signal polling (`mm_tune.py`), the matching systemd/udev examples, and
`docs/PEARL.md` with the observed root causes (data-path HIF, APN, activation
timing, NetworkManager churn) plus the current voice/IMS status.

Data is normally owned by the `mtk-soc` plugin of
`MT6895-Mainline/modemmanager-mtk-soc`, which activates the PDP over **MIPC
direct-IP** (`/dev/ttyCMIPC1`) and lets NetworkManager configure `ccmni0`;
`data_up.py` is the fallback for a stock ModemManager.  See
`docs/MODEMANAGER.md` for the build, the two udev traps and
`tools/mipc-test.py`, a standalone MIPC handshake checker.

The historical Pearl settings are documented in `docs/PEARL.md`.

## Layout

```text
src/mtk_ccci_userspace/  owner daemon and protocol responders
systemd/                 service templates
config/                  environment template
docs/                    architecture and deployment contract
tests/                   host-side safety checks
```

## Configuration

The owner uses environment variables instead of hard-coded private paths:

- `MDINIT_OVERLAY_ROOT`
- `MTK_CCCI_VENDOR_ROOT`
- `MTK_CCCI_VENDOR_ETC_ROOT`
- `MTK_CCCI_PRIVATE_ROOT`
- `MTK_CCCI_PROPERTY_TABLE`
- `MTK_CCCI_BOARD` (`rubens` or `qqcandy`)
- `MTK_CCCI_EXPECTED_KERNEL`
- `MTK_CCCI_EXPECTED_NOTES_SHA256`

Build and install with Meson:

```sh
meson setup build --prefix=/usr --libexecdir=libexec
meson compile -C build
meson test -C build
meson install -C build
```

Only the Python sources and example configurations are installed. The service
is not automatically enabled. See `docs/DEPLOYMENT.md` before attempting to
start the experimental owner; the board readiness gate is external.

The qqcandy profile requires read-only mounts from the deployment layer.
The owner must run under a dedicated systemd unit so closing its monitor file
descriptor cannot silently stop the modem.

## License

The original implementation in this repository is released under
GPL-2.0-or-later. Kernel and ModemManager dependencies retain their upstream
licenses. See `LICENSE`.
