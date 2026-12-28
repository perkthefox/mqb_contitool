# ContiTool Architecture, CAN Transports, Bus Scanner & J533 RAM-Bridge

[![Читать по-русски](https://img.shields.io/badge/lang-Русский-blue)](architecture-and-transports.md) • [Back to `docs/` index](README.md)

This document describes **ContiTool (`2.3.x`)** at the software-architecture level: how the codebase is layered, how every CAN adapter backend works and why its quirks exist, how the transparent **`19 J533` RH850 RAM-Bridge** works, how `can_scan_bus()` discovers and classifies all six supported MQB ECUs, and how session storage, cancellation safety, and Problem Report redaction are enforced.

---

## 1. Four-Layer Software Architecture

Everything under `src/contitool/` follows a strict 4-layer dependency boundary:

```mermaid
flowchart TD
    GUI["GUI (src/contitool/gui/) · PySide6"] --> CAN["Live CAN & Protocols (src/contitool/can/)"]
    CLI["CLI (src/contitool/cli/main.py) · argparse"] --> CAN
    GUI --> CORE["Offline Core (src/contitool/core/) · pure Python"]
    CLI --> CORE
    CAN --> CORE
    CAN --> INFRA["Infrastructure: progress.py · storage.py · i18n.py"]
    GUI --> INFRA
    GUI --> REPORT["report.py · updates.py"]
```

| Layer | Directory / Files | Responsibilities & Dependency Boundary |
| :--- | :--- | :--- |
| **Offline Core** | `src/contitool/core/` | Pure deterministic dump parsers, cryptography, checksums, firmware profiles, binary patchers, ZDC/ODIS XML engine, FRF unpacking, and DTC tables. **Zero CAN I/O and zero Qt imports.** |
| **Live Bus & Protocols** | `src/contitool/can/` | Adapter transports (`ports.py`, `transport.py`, `canhacker.py`, `j2534.py`, `dpdu.py`), RH850 assembler & RAM applets (`hw_applets.py`, `payloads.py`), transparent J533 RAM-bridge (`bridge.py`), bus scanner (`ecus.py`), and ECU bench workflows (`workflows.py`, `fpke.py`, `kombi.py`, `bcm.py`, `mrr.py`, `elv.py`). **Zero Qt imports.** |
| **Desktop GUI** | `src/contitool/gui/` | `PySide6` desktop studio that **never duplicates protocol logic**; every live/offline task calls `core/` and `can/` on a background thread. |
| **CLI** | `src/contitool/cli/main.py` | `argparse` frontend calling the exact same `core/` and `can/` functions via `CliProgressDisplay.create_reporter()`. Invoking with no subcommand (or `gui` / `wizard`) launches `run_gui()`. |

### Desktop GUI Organization (`src/contitool/gui/`)

- **`MainWindow` (`gui/main_window.py`)**: owns a single `OperationRunner`, `Workspace`, `CanConnection`, `ExecutionPanel`, `TerminalScreen`, and a `QStackedWidget` of 8 screens (`StartScreen`, `BusScreen`, `EcuScreen` `19 J533`, `FpkeScreen`, `KombiScreen`, `BcmScreen`, `MrrScreen`, `ElvScreen`).
  - Tracks `_active_screen` and `_last_cluster_screen` so an open `17 FPK_E / Kombi` cluster dump can supply key material (`IDac`, `GFA`, `K_ffb`, VIN) directly to `09 BCM`, `13 ACC MRR`, and `2B ELV` (`_provide_fpke_cluster_material`).
  - Catches `Stage1SilentError` to invoke `offer_fingerprint_cure()`.
  - On `closeEvent()` during an active flash write, sets `_quit_when_idle` instead of destroying a running `QThread`.
- **`Workspace` (`gui/workspace.py`)**: tracks J533 dump slots (`KINDS = ("cflash", "dflash", "uflash")`, `OPTIONAL_KINDS = ("eeprom", "opbt")`). **Original files are never modified in place** — edits go to `<folder>/ContiTool_edited/` (`EDIT_DIR`), and written status is keyed by SHA-256. `other_ecu_dflash_label()` prevents opening `17 FPK_E`, `2B ELV`, or `13 ACC MRR` DataFlash files as a J533 dump.
- **`OperationWorker` / `OperationRunner` (`gui/worker.py`)**: enforces single-flight background execution on a `QThread`. Streams `StepSnapshot`, `ProgressSnapshot`, and `LogEntry` to the UI via `Qt.ConnectionType.QueuedConnection`, separates `OperationCancelledError` from runtime failures (including `SystemExit`), and records a `Failure` object for Problem Reports.
- **`CanConnection` (`gui/connection.py`)**: stores adapter settings in `QSettings`, intentionally **not** persisting 120 Ω wiring confirmation across restarts (except `BUILTIN_TERMINATION = ("dpdu", "j2534")` and `canhacker` when its built-in 120 Ω terminator is enabled). Changing adapters closes any cached FPK_E link (`close_active_fpke_link()`) and D-PDU session (`dpdu.close_session()`).
- **`CanSession` (`gui/can_session.py`)**: dedicated `QThread` behind `TerminalScreen` wrapping `J533CanLink.bus` in a `_Tap` proxy that captures up to `50,000` raw/ISO-TP frames into a `deque[TraceRow]` with live UDS/NRC decoding (`describe_uds()`).

### Cross-Cutting Infrastructure (`progress.py`, `storage.py`, `report.py`, `i18n.py`, `updates.py`)

1. **Progress & Safe Cancellation (`src/contitool/progress.py`)**:
   - `OperationCancelledError` inherits from **`BaseException`**, **not** `Exception`. *Why:* CAN retry/fallback loops catch `LINK_ERRORS = (TimeoutError, RuntimeError, can.CanError)`. As an ordinary `Exception`, clicking Cancel would be mistaken for a link timeout and trigger retry attempts; inheriting from `BaseException` bypasses retry handlers while still running every `finally:` cleanup block.
   - **`reporter.uninterruptible()`** (and `@_uninterruptible` in `can/workflows.py`) increments `_writing` during flash erase/program sections so user cancellation waits until the critical write finishes cleanly instead of leaving an ECU half-erased.
2. **Per-Unit Storage Layout (`src/contitool/storage.py`)**:
   - `runs_root()` creates `contitool_runs/` next to the application (verified with a live write probe), falling back to `Documents/ContiTool/contitool_runs` on read-only installs (e.g. `Program Files` or a quarantined macOS `.app`).
   - Layout per ECU (`<PN>_<FAZIT>`):
     - `dumps/base_read/` — first complete read (promoted atomically by `keep_as_base()`, rewriting `manifest.json` paths via `os.replace`);
     - `dumps/<YYYY-MM-DD_HH-MM-SS>_read/` — subsequent full reads;
     - `dumps/<YYYY-MM-DD_HH-MM-SS>_flashed/` — post-write snapshot (`record_flashed()`) with SHA-256 and `changed_ranges()` diff against `base_read`;
     - `writes/<YYYY-MM-DD_HH-MM-SS>_<kind>/` — operation logs and pre-write backups (`*_before.bin`).
3. **Problem Report Privacy & Redaction (`src/contitool/report.py`)**:
   - `build_report_zip()` packs `README.txt`, `issue.md`, `contitool_log.txt`, `traceback.txt`, bounded `can.jsonl` excerpts (`300` head + `5,000` tail lines; `4 MB` tail seek for files `> 16 MB`), and active D-PDU driver logs (`40 MB` budget, `8 MB` tail per file).
   - **Always excludes** `*.zip`, `*.pem`, `contitool_keys/`, and any JSON containing `"d_hex"`. When `dumps=None` (default), also excludes `*.bin`, `*.can.log`, and `_SECRET_SESSION_FILENAMES` (`immo_passport.json`, `mrr_keys.json`, `bcm_keys.json`, `bcm_ffb_backup.json`, `bcm_report.json`, `bcm_report.txt`, `elv_backup_report.json`).
   - `mask_ids()` redacts OS user home paths (`~`), 26 secret JSON keys (`cs`, `kc`, `k_ffb`, `ika_hex`, `active_ika_hex`, `gfa_hex`, `new_gfa_hex`, `S0/S1`, `k5_hex`, `idcode`, `pdu_80_01_hex`, `pdu_80_02_hex`, etc.), labeled plain-text secrets (`IKA`, `GFA`, `K_ffb`, `K_5`, `IDCODE`, etc.), the last 6 characters of VINs, and the last 8 digits of FAZIT IDs.
4. **Localization & Updates (`i18n.py`, `updates.py`)**:
   - `tr(ru, en)` with live GUI re-translation via `weakref.WeakMethod` (`subscribe_lang_change()`).
   - Privacy-preserving GitHub Releases checker (every 20 hours) with isolated `stable` (`releases/latest`) and `candidate` (`-rcN`, auto-graduating to newer final releases) channels.

---

## 2. CAN Adapters & Transport Backends (`src/contitool/can/`)

`ports.py` registers 9 interfaces (`SUPPORTED_CAN_INTERFACES`): `slcan`, `canhacker`, `gs_usb`, `socketcan`, `pcan`, `kvaser`, `vector`, `j2534`, `dpdu`.

| Interface | Module | Platforms | 11/29-bit Raw CAN | High-Rate Streaming (`0x6F1`/`0x77E`) | `J533` RAM-Bridge |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **`slcan`** (CANable / Lawicel) | `transport.py` | Win / macOS / Linux | Full | High (with Windows bulk patch) | Yes |
| **`canhacker`** (CAN Hacker 3.x) | `canhacker.py` | Win / macOS / Linux | Full + 120 Ω term. | High (`send_batch`) | Yes |
| **`gs_usb`** (candleLight) | `transport.py` | Win / macOS / Linux | Full | Highest | Yes |
| **`socketcan`** (`can0`) | `transport.py` | Linux | Full | Highest | Yes |
| **`pcan` / `kvaser` / `vector`** | `transport.py` | Win / Linux | Full | Highest | Yes |
| **`j2534`** (PassThru 04.04) | `j2534.py` | Windows | Raw CAN + HW `ISO15765` | Medium (auto burst downshift) | No |
| **`dpdu`** (`VAS 6154 / VNCI`) | `dpdu.py` | Windows x64 | RawMode / `nonraw` / HW UDS | VCI-limited (see below) | Only if `every_id_raw=True` |

### `SLCAN`, `SocketCAN` & Common Transport (`src/contitool/can/transport.py`)

- **Windows SLCAN bulk-read tuning (`_tune_slcan_bus`)**:
  - *Why:* `python-can`'s default SLCAN implementation calls `serialPortOrig.read(1)` per byte (~22 Win32 kernel IRPs per CAN frame ≈ 70,000 IRPs/s), capping throughput around ~1,530 fps and overflowing `usbser.sys`'s 4 KB FIFO during 500 kbit/s flash dumps.
  - *How:* `_tune_slcan_bus` replaces `_recv_internal` with bulk `in_waiting` draining (`_bulk_read` + `_pop_slcan_line`), resizes `usbser.sys` buffers to `SLCAN_RX_BUFFER = 256 KB` (`tx=64 KB`), acquires `winmm.timeBeginPeriod(1)` (eliminating 15.6 ms sleep quantization), and sets `STmin = 1 ms` in FlowControl for long ISO-TP receives.
- **ISO-TP & Mid-Flash Recovery (`J533CanLink`)**:
  - `positive_prefix()` matches response echo bytes (`0x22`: 2 B, `0x2E`: 2 B, `0x31`: 3 B, `0x36`: 1 B) to discard stale frames and extends waits by `P2_STAR_WAIT = 6.0 s` on `7F xx 78`.
  - If hardware ISO-TP (`uds_session`) fails mid-flash during `0x36` (`HW_TRANSFER_DATA_RETRIES = 2`), `drop_hw_uds()` seamlessly falls back to software ISO-TP (unless `bus.spent` or `uds_only`) so an erased ECU is never left stranded.

### `CAN Hacker 3.x` (`src/contitool/can/canhacker.py`)

- Shares STM32 VCP USB VID:PID `0483:5740` with STM32 CANable boards, so unnamed `0483:5740` ports are offered under both `slcan` and `canhacker`.
- Speaks the **native CarBUS Analyzer binary protocol v22** over `pyserial` (`115,200` baud), not ASCII Lawicel/SLCAN:
  - Sync handshake: `A5 00 A5 00 -> 5A 00 5A 00`.
  - **Extended 6-byte header** (`cmd, seq, flags[2LE], dsize[2LE]`) applies **strictly to `CMD_MESSAGE (0x40)`** (`20..84` B payload).
  - **Short 4-byte header** (`cmd, seq, flags, dsize`) applies to all control commands AND **`CMD_BUS_ERROR (0x48)`** (`48 seq ch_flag 04 <error32>`). *Why:* an un-ACKed bench bus emits `0x48` continuously; parsing it as a 6-byte extended header desynchronized the entire parser stream.
  - **`CMD_NOP (0x00)`** is matched strictly as `00 00 00 00`; invalid bytes resync by 1 byte (`resyncs`).
  - Built-in 120 Ω terminator is controlled per channel via `CMD_CHANNEL_CONFIG (0x11)` + `FLAG_CONFIG_TERMINATOR (0x05)` with a **3-attempt retry** on `CarBusError` (`set_terminator()`). Must stay OFF on a live vehicle bus.

### `J2534 PassThru 04.04` (`src/contitool/can/j2534.py`, Windows)

- Enumerates 64- and 32-bit `HKLM\SOFTWARE\PassThruSupport.04.04` entries and checks PE bitness via `dll_bits()`.
- Connects `PROTOCOL_CAN (5)` by default with accept-all 11-bit and 29-bit `PASS_FILTER` rules so non-ISO-TP RAM-Loader traffic (`0x6F0/0x6F1`) passes freely.
- Raises `J2534BufferOverflowError` on `ERR_BUFFER_OVERFLOW (0x12)`, allowing callers to clear the driver RX buffer (`IOCTL_CLEAR_RX_BUFFER`) and downshift read bursts (`16 KB -> 4 KB`).
- Temporarily switches into hardware `PROTOCOL_ISO15765 (6)` (`uds_session`) with `FLOW_CONTROL_FILTER` for long J533 UDS flashes and restores raw CAN on exit.

### `VW D-PDU` (`VAS 6154 / VNCI 6154A`, `src/contitool/can/dpdu.py`, Windows x64)

- Bundles verified driver `27.2` (`dpdu/VW_PDUAPI_27.2`). Drivers `30.x/31.x` (`UNSTABLE_DRIVER_MAJOR = 30`) hang around block ~550/2,975 during UDS flashes and require explicit confirmation.
- `check_vci_free()` refuses to run alongside `ODIS` / `VCTool`, and `PDUModuleConnect` rides out silent ~30 s VCI firmware reflashes (`ERR_FCT_FAILED` + retry).
- **Dual-Link RawMode (`RAWCAN_OBD6_14 = 0x30030003`)**:
  - Separate TX link (`CllCreateFlag = 80 00 00 00`) and RX monitor (`80 00 00 01`, `CP_CollectTimeout = 10 ms`, background `dpdu-rx` thread, `50,000`-frame queue).
  - **Ordering & adaptive pipelining:** defaults to `MAX_TX_IN_FLIGHT = 1` because VCI firmware queues overflow at ~14–50 CoPs and reorder frames. On slow VNCI 6154A units (`>= 50 ms` RTT, where 130–200 ms gaps violate J533 RAM-Loader's ~150 ms timeout `03 00 02 00 01`), pipelining automatically opens to `SLOW_TX_IN_FLIGHT = 4`, dropping immediately back to `1` on `ERR_TX_QUEUE_FULL (0x70)`.
  - **TX link recycling (`maybe_recycle_tx`):** some VNCIs restart their internal TCP daemon after ~125,000 RawMode TX primitives on one link, so `h_tx` is recycled cleanly at boundaries after `20,000` frames (`5,000` on session release) while `h_rx` remains up.
  - **3-Tier Fallback (`fallback_from_silent_raw`)**:
    1. *CAN1 Priming (`_raw_needs_prime`):* VNCIs that mute RawMode RX until an `ISO_15765` link runs are primed on demand via `PRIME_PAIRS` (`0x710/0x77A`, `0x6F0/0x6F1`, all slave UDS pairs, and `0x01B/0x01A` for ELV). Because priming locks RX filtering to one pair, `every_id_raw` becomes `False` (disabling the RAM-bridge).
    2. *Fixed-ID `ISO_11898_RAW` (`nonraw`):* dedicated URID links for `0x710/0x77A` and `0x6F0/0x6F1`.
    3. *ODIS-Aligned Hardware `ISO_15765_3` (`uds_only` / `uds_session`):* 60 exact `ODIS_UDS_COMPARAMS` matching ODIS-E.
- **Why D-PDU differs from native USB CAN on high-rate / extended workflows:**
  - *TX pace (3–7 ms vs 0.25 ms):* D-PDU cannot stream FPK_E's 1,020-frame Level-8 exploit directly (`0.35 ms/frame`); over J533, ContiTool offloads the entire table to J533 RAM and fires it at wire speed via `BURST-GO`.
  - *RX monitor lag:* J533 bursts are capped at `16 KB` instead of `64 KB`; MRR disables `0x77E` fast-read on D-PDU and uses `XCP SHORT_UPLOAD` + `XCP BUILD_CHECKSUM` verification.
  - *`spent` sentinel:* fatal VCI/link loss sets `bus.spent = True` so polling and `finally:` paths exit immediately without compounding timeouts.

---

## 3. Transparent `19 J533` RH850 RAM-Bridge (`can/bridge.py`, `can/hw_applets.py`)

### Why It Exists

Stock J533 Application firmware only routes 11-bit diagnostic UDS ISO-TP between Diagnosis CAN (`ch3`) and vehicle sub-buses. It drops raw CAN frames essential for memory, flash, and immobilizer tasks:
- `KL15 0x3C0` ignition and `NM 0x1B000010` wake frames,
- `WFS5 0x01B / 0x01A` (`2B ELV` partner MAC recovery),
- high-rate 11-bit streaming IDs (`0x77E` MRR Fast CAN, `0x6F1` FPK_E stream),
- non-routed 29-bit channels (`FPK_E 0x1BFCA2xx / 0x17FA0E14`, `BCM XCP / WFS Ch 3`, `MRR XCP 0x1BFEBA00/01`, `ELV 0x1BFD8A0B/0A`).

### `RSCAN0` (`0xFFD00000`) Channel Map on `3Q0 907 530`

Verified from `Cflash` (`Port_Config @ 0x0C5B4`, `CanTrcv @ 0x0446BC`). The bridge always links **Diag CAN (`ch3`, `STB = P8_10`)** to `target_channel` (`J533_BUS_CHANNELS`):

| `RSCAN0` Channel | Vehicle Sub-Bus | Typical ECUs | Active-Low `STB` Pin |
| :---: | :--- | :--- | :---: |
| **`ch0`** | `Komfort CAN` | `17 FPK_E / Kombi`, `09 BCM`, `2B ELV` | `P11_12` |
| **`ch1`** | `Antrieb CAN` (Drivetrain) | `01` Engine, `02` TCU | `P11_13` |
| **`ch2`** | `Extended CAN` | `13 ACC MRR`, `A5`, `3C` | `P0_6` |
| **`ch3`** | `Diagnosis CAN` *(host)* | OBD / Bench tester (`T20 Pin 19/9`) | `P8_10` |
| **`ch4`** | `Infotainment CAN` | `5F MIB`, `47` Amplifier | `P0_8` |
| **`ch5`** | `Fahrwerk CAN` (Chassis) | `03 ESP`, `44` Steering | `P8_2` |

### Step-by-Step Operation (`J533CanBridge` + `build_j533_can_bridge_applet`)

1. **Zero-flash entry:** enters J533's factory RAM-Loader (`enter_ram_loader()` -> `0x0100120E`) and uploads an on-the-fly assembled RH850/F1L applet (~1.5 KB from `_Rh850Builder`) to `0xFEDF8138`. **No J533 flash is modified.**
2. **Transceiver power-up & `WAIT_TRCV_SETTLE`:**
   - Re-initializes CAN0..CAN5 port alternate functions (`Port 0/1/8/11/18`), pulls `STB` LOW only for `ch3` and `target_channel`, and drives **`P18_3 = HIGH` (`DIO 42`)** to re-enable the 5 V CAN transceiver rail (reset to 0 when FBL boots after `SWRESA`).
   - Runs **`WAIT_TRCV_SETTLE`** (`10,000` iterations calling `SUB_WDT`, ~4–5 ms at 80 MHz) so transceivers stabilize before `RSCAN0` enters Communication Mode.
3. **`RSCAN0` setup & silicon `GAFL` filtering:**
   - Copies live 500 kbit/s bit-timing from `C3CFG (0xFFD00030)` to `CtargetCFG`.
   - Programs either wildcard accept-all rules (`GAFLID=0, GAFLM=0`) into 32-deep RX FIFOs (`RFCC0`: `ch3 -> target`, `RFCC1`: `target -> ch3`), OR exact hardware `GAFL` filters (`target_rx_filter`, 1..15 `(can_id, is_extended)` entries used by `FPK_E`, `BCM`, `MRR`, `ELV`) that drop cyclic vehicle traffic in RSCAN0 silicon before RX FIFO 1.
   - Uses one TX buffer per direction (`TM48` on `ch3`, `TM[16*target]` on `target`) to guarantee strict FIFO frame order.
   - Emits **`0x6F1: J533BRDG`** once both channels are live.
4. **Hot loop, `BURST-GO`, and fault resilience:**
   - Feeds `WDTA0` (`0xFFED0000`) and `WDTA1` (`0xFFED1000`) every iteration.
   - Checks **`0x6F0: STOPBRDG`** *before* sub-bus TX wait and aborts stalled TX via `TMTAR` after ~5–10 ms, so an unplugged sub-bus cannot hang teardown.
   - Optional **`0x6F0: BURST-GO`** fires a preloaded table of 29-bit frames directly from J533 RAM onto the sub-bus at wire pace (~60 µs gap), answering `0x6F1: BURST-OK` or `BURST-NA` on missing ACK.
   - Auto-exits after `idle_limit` (`40,000,000` default; `160,000,000` during silent 256 KiB MRR sector erases).
5. **Clean return to Application:** on `0x6F0: STOPBRDG` (or idle timeout), replies `0x6F1: BRDG-END` and triggers hardware reset `SWRESA (0xFFF80A04)`. The host waits `1.4 s` and confirms normal J533 Application boot via `_probe_app_or_fbl()` (verifying app-only DID `0xF197`/`0x0600`).

---

## 4. CAN Bus Scanner & ECU Registry (`src/contitool/can/ecus.py`)

`ECU_SPECS` registers all 6 supported MQB ECUs:

| Kind | VW Addr | UDS TX -> RX | FC Pad | `J533` Sub-Bus | Bridge Needed for Memory | Direct Wake |
| :--- | :---: | :---: | :---: | :--- | :---: | :---: |
| `j533` | `19` | `0x710 -> 0x77A` | `0x00` | Gateway itself | No (RAM-Loader) | No |
| `fpke` | `17` | `0x714 -> 0x77E` | `0x00` | `ch0` Komfort | **Yes** | **Yes** (`0x3C0/0x663/0x585/0x3BE`) |
| `kombi` | `17` | `0x714 -> 0x77E` | `0x00` | `ch0` Komfort | **No** (pure UDS) | **Yes** |
| `bcm` | `09` | `0x70E -> 0x778` | `0xAA` | `ch0` Komfort | **Yes** | **Yes** (`0x1B000010` + `0x3C0`) |
| `mrr` | `13` | `0x757 -> 0x7C1` | `0x00` | `ch2` Extended | **Yes** | No |
| `elv` | `2B` | `0x731 -> 0x79B` *(+ 29-bit `0x17FC0231/0x17FE0231`)* | `0x55` | `ch0` Komfort | **Yes** | **Yes** (`0x1B000010` NM) |

**How `can_scan_bus()` works:**
1. Always probes `19 J533` (`0x710/0x77A`) first to detect gateway topology, FBL state (`22 F1DF` bit 2), and RAM-bridge eligibility (`gw_bridge_capable`).
2. **Gateway topology (`topology="gateway"`):** probes deduplicated slave UDS IDs (`0x714` is classified into `fpke` vs `kombi` via `is_kombi_ident()` / `is_fpke_ident()`), retrying once after `150 ms` on raw CAN so sleeping sub-bus ECUs wake on the first routed request.
3. **Direct topology (`topology="direct"`):** runs ECU-specific wake sequences for `17 FPK_E/Kombi`, `09 BCM`, and `2B ELV` (with 29-bit ELV UDS fallback).
4. **Capability computation:** assigns `"uds"`, `"memory"`, `"bridge_memory"`, `"dtc"`, and `"terminal"` per ECU and emits non-blocking advisories (e.g. 29-bit D-PDU warning or bridge unavailability).

---

## 5. `19 J533` Additions in `2.3.x`

Core J533 read/write, Component Protection, and SWaP/RSA internals are documented in [`can-read-write.en.md`](can-read-write.en.md), [`component-protection.en.md`](component-protection.en.md), and [`engineering-and-swap.en.md`](engineering-and-swap.en.md). `2.3.x` adds:
- **Hardware Identity & SPI EEPROM Applets (`can/hw_applets.py`, `core/hw_extra.py`):**
  - `OPBT_READER_STUB` reads the 256-byte Extra Area (`0xFF300000` via `BFASELR = 0xFFC59008`): `OPBT0..OPBT8`, 16-byte `IDCODE`, OTP/Security flags, and 32-byte SCDS `Chip ID (0xFFCD00E0)`.
  - `EEPROM_M95640_READER_STUB` dumps the external 8 KB `ST M95640` SPI EEPROM via `CSIH1` (`P10.11 CS#`), decoding `RDSR`, the 96-entry NvM table, Long Coding, Verbauliste, stored DTCs, and `NvM 0x5E` (CP learned mask & engineering disable flags).
  - `build_m95640_writer_payload` programs changed 32-byte pages of the same EEPROM (`WREN`, `WRITE`, `RDSR.WIP` polling); `can write-eeprom` checks the owner, saves the old image and reads everything back.
- **ZDC Parameterization & ODIS XML Engine (`core/zdc.py`, `core/zdc_templates.py`):**
  - Dynamic UDS `0x34` map parsing from the gateway's own `Cflash.bin` (`parse_cflash_zdc_upload_map()`), full ODIS XML round-trip (`parse_odis_zdc_file` / `build_odis_zdc_file`), and structured editors for `ZDC #1` (MKE), `#2` (SSA), `#4` (FPA, including 4MOTION Active Control rotary knob, `Inst1` hybrid slots, and `FPA_SHARED_SECTIONS = 206` safety cap), and `#6` (BEM, 9 slots + 21 ROM records).
- **Multi-FSC & Foreign VCRN Protection (`core/patcher.py`, `core/analyzer.py`):**
  - Splits slots into `active_fscs` (native `VCRN`) and `foreign_fscs` (donor `VCRN`), preserving native certificates byte-for-byte, preventing donor VIN inheritance, and rebuilding foreign slots as clean 192-byte factory Multi-FSC entries.
- **Modular Bilingual DTC Tables (`core/dtc.py`, `dtc_{j533,fpke,bcm,mrr,elv}.py`):** unified `active` / `stored` / `untested` classification and ODIS descriptions across all five diagnostic ECU families.
