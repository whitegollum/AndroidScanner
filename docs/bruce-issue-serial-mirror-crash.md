<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Borrador de incidencia para github.com/BruceDevices/firmware. Rellenar los campos marcados con TODO antes de publicarla. -->

# `display start` and `display dump` crash the device (LoadProhibited on core 0)

## Summary

On an ESP32-S3 board with native USB (303A:1001), the serial screen-mirror commands crash the firmware:

- `display start` → **Guru Meditation Error: Core 0 panic'ed (LoadProhibited)** about 60 ms after printing `Display: Started async serial`. 100% reproducible (3/3 in the capture below).
- `display dump` → prints `Binary Dump:` followed by repeated 32-bit values such as `3FCD6EA0 3FCD6EA0 3FCD6EA0 …` (they look like DRAM addresses, not the expected 2-digit hex bytes), then the same LoadProhibited panic. The dump never reaches `[End of Dump]` (0/3 completed).

The device reboots (`rst:0xc (RTC_SW_CPU_RST)`) each time.

## Environment

- Board: TODO (model). ESP32-S3, PSRAM 8 MB (`[PSRAM] init=1 found=1 total=8388608`), native USB-Serial-JTAG 303A:1001.
- Firmware: TODO (output of `info`). `ELF file SHA256: 74d541f19` (as printed in the panic).
- Host: Android phone over USB OTG, 115200 8N1, commands terminated with `\n`. The same commands can be sent from any serial monitor.
- SD card not inserted (boot log shows `SDCARD NOT mounted`), in case it matters.

## Steps to reproduce

1. Boot the device and wait for the CLI (~9 s after reset).
2. Send `display start`.
3. The device panics and reboots.

Separately:

1. Send `display dump`.
2. The output shows repeated 32-bit words instead of bytes, then the device panics.

## Panic (after `display start`)

```
COMMAND: display start
Display: Started async serial
Guru Meditation Error: Core  0 panic'ed (LoadProhibited). Exception was unhandled.

Core  0 register dump:
PC      : 0x403868e1  PS      : 0x00060b33  A0      : 0x80386aed  A1      : 0x3fcdc7f0
A2      : 0x3fcafb88  A3      : 0x3fcdcc4c  A4      : 0xb33fffff  A5      : 0x00060023
A6      : 0x00000001  A7      : 0x3fceec74  A8      : 0x3fcd6e8c  A9      : 0x0001124e
A10     : 0x0000ff00  A11     : 0x00000000  A12     : 0x00060020  A13     : 0x00060023
A14     : 0x3fcc94f0  A15     : 0x0000002f  SAR     : 0x00000018  EXCCAUSE: 0x0000001c
EXCVADDR: 0x0000ff00  LBEG    : 0x40056fc5  LEND    : 0x40056fe7  LCOUNT  : 0xffffffff

Backtrace: 0x403868de:0x3fcdc7f0 0x40386aea:0x3fcdc810 0x403873ec:0x3fcdc830 0x40385696:0x3fcdc850 0x420da00e:0x3fcdc890 0x40385c6d:0x3fcdc9d0

ELF file SHA256: 74d541f19

Rebooting...
ESP-ROM:esp32s3-20210327
rst:0xc (RTC_SW_CPU_RST),boot:0xa (SPI_FAST_FLASH_BOOT)
```

The second and third attempts give the same backtrace (only stack addresses differ), with `EXCVADDR` `0x8037…`/`0x8038…`.

## Panic (after `display dump`, earlier session)

```
3FCD6EA0 3FCD6EA0 3FCD6EA0 3FCD6EA0 3FCD6EA0 3Guru Meditation Error: Core  0 panic'ed (LoadProhibited). Exception was unhandled.
Backtrace: 0x40386fc3:0x3fca2e60 0x4038645f:0x3fca2e80 0x403864dc:0x3fca2ea0 0x4037e875:0x3fca2ec0 0x400559dd:0x3fcdc6d0 0x40385f07:0x3fcdc6e0 0x40385667:0x3fcdc700 0x420da00e:0x3fcdc740 0x40385c6d:0x3fcdc880
```

Frame `0x420da00e` appears in every backtrace, for both commands.

## Notes

- `EXCVADDR: 0x0000ff00` with `A10 = 0x0000ff00` suggests a read through an invalid pointer (small value or uninitialized).
- Both commands go through the TFT logger (`startAsyncSerial` / `getTftInfo` for `start`, `getBinLog` for `dump`), so the common cause may be there; I could not decode the backtrace without the matching ELF.
- `nav <key>` works fine over serial.

I can test a fix or provide more captures (full timestamped hex log of the serial session is available).
