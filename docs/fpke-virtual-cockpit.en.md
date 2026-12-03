# Digital Instrument Cluster `17 FPK_E / Virtual Cockpit` (Continental `RH850/D1L`)

[![Читать на русском](https://img.shields.io/badge/lang-Русский-blue)](fpke-virtual-cockpit.md) • [Back to `docs/` index](README.md)

This document describes the technical architecture of **ContiTool** support for the **VAG MQB `17 FPK_E / Virtual Cockpit / Active Info Display`** digital instrument cluster (**Continental**, **Renesas `RH850/D1L`**): flash memory map, 12 verified firmware profiles, CAN channels and bench ignition keepalive, persistent diagnostic session, fast `RSCAN0` streaming readout, hardware `FACI Blank Check`, differential `DataFlash` updates, bench-coil transponder workflows, `A -> B` replacement transfer, and code organization.

---

## 1. Hardware Platform, Memory Map & Software Profiles

### `RH850/D1L` Memory Map (`src/contitool/core/fpke.py`)

| Region | Base Address | Size | Purpose |
| :--- | :---: | :---: | :--- |
| **`CFLASH`** (CodeFlash) | `0x00000000` | `2 MiB` (`0x200000`) | Main application & bootloader (`BOLO`, RSA key table, `fpke_crc32_app`, `Okumura LZSS` compression) |
| **`BFLASH`** (BootFlash) | buffered access | `96 KiB` | Primary boot region & service structures (read via `build_fpke_bflash_buf_applet`) |
| **`UFLASH`** (UserBoot) | `0x01000000` | `32 KiB` (`0x8000`) | UserBoot region (read via `build_fpke_uflash_buf_applet`) |
| **`DFLASH`** (DataFlash) | `0xFF200000` | `64 KiB` (`0x10000`) | `Renesas EEL T01` pool (`0x0000..0xDFFF`, `64 B` blocks with 24-bit `eel_cs24`) + `.FBL_RSAKEY @ 0xED00` |
| **`Extra Area`** (OPBT / OTP) | `0xFF300000` | `256 B` | MCU option bytes (`validate_fpke_extra_area`, `analyze_fpke_extra_area`) |

Platform gating (`fpke_is_non_continental`, `is_fpke_ident`, `fpke_support_info`) rejects Bosch, Visteon / JCI, MQB-Evo, and analog `VDD` clusters before any write operation.

### 12 Verified Software Profiles (`FPKE_PROFILES`, `src/contitool/can/fpke.py`)

| Profile | Platform / Part Numbers | `CanTp` Channel | Notes |
| :--- | :--- | :---: | :--- |
| **`83a`** | Audi FPK_E (`83A 920 700 E`, SW `6170`/`6181`) | `9` | Reference Audi Virtual Cockpit profile |
| **`5400`** | Audi FPK_E (`83A 920 700 D`, SW `5400`) | `9` | Audi `83A...D` family |
| **`5320`** | Audi FPK_E (`83A 920 700 D`, SW `5320`) | `9` | Audi `83A...D` family |
| **`4320`** | Audi FPK_E (`83A 920 700 B / 800 B`, SW `4320`) | `9` | Audi `83A...B` family |
| **`4193`** | SEAT / VW FPK_E (`6F0 920 790 A`, SW `4193`) | `9` | MQB-A0 / MQB family |
| **`1703`** | VW / Škoda FPK_E (`5E0 920 790 A`, SW `1703`) | `3` | Reference VW/Škoda profile |
| **`1701`** | SEAT / VW FPK_E (`5F0 920 790 A / 2G0 920 790 A`) | `3` | Shares RAM layout with `1703` |
| **`1711`** | VW / Škoda FPK_E (`5E0 920 790 A`, SW `1711`) | `3` | Shares RAM layout with `1703` |
| **`1691`** | VW / Škoda FPK_E (`565 920 790 A`, SW `1691`) | `3` | Shares RAM layout with `1703` |
| **`1651`** | VW FPK_E (`17A 920 790 A`, SW `1651`) | `3` | Distinct RAM layout (`0xFEDEB078`) |
| **`0640`** | SEAT / VW FPK_E (`5F0 920 790`, SW `0640`/`0620`) | `3` | Earlier SW `06xx` generation |
| **`0510`** | VW FPK_E (`17A 920 790`, SW `0510`) | `3` | Earlier SW `05xx` generation |

Profiles are auto-detected via `fpke_detect_sw_profile()` using UDS `DID F189` (SW version) and `F187 / F191` (part number).

---

## 2. CAN Channels, Bench Power Keepalive & Persistent Session

### CAN Identifiers (`FpkeCanLink`)

| Purpose | CAN ID | Notes |
| :--- | :---: | :--- |
| **Standard UDS ISO-TP** | `0x714 -> 0x77E` | 11-bit, `500 kbit/s` |
| **Fast `RSCAN0` streaming** | `0x6F1` (RX) | High-speed `1,024 B` chunks (~`26 KB/s`) |
| **29-bit service channels** | `0x1BFCA2EC / ED / EE`, `0x17FA0E14` | Extended diagnostic & inter-ECU channels |
| **Bench wake & ignition** | `0x1B000010` (NM), `0x3C0` (`Klemmen_Status_01`) | `0x3C0` uses valid `CRC8H2F` (`fpke_e2e_crc`); `set_kl15(True/False)` shares `_kl15_cnt` and `_kl15_lock` with the background keepalive thread |
| **Bench bus simulation** | `0x663`, `0x585`, `0x3BE`, `0x5BF` (MFL), `0x31B / 0x0FD / 0x65D / 0x040` | Auxiliary frames (`build_fpke_drive_frame`) for bench display and indicator testing |

### Persistent Session & Diagnostic Service Access

- **`open_or_reuse_fpke_link()` / `get_active_fpke_link()`:** keeps a single active `FpkeCanLink` across consecutive operations (readout, inspection, write, bench-coil steps) so service state, `TesterPresent`, and `Kl.15` stay uninterrupted.
- **`fpke_ensure_level8()` / `fpke_authenticate_fd11()`:** verifies the active diagnostic session (`fpke_check_level8`), establishes the profile-matched service session (`fpke_establish_level8`, verified with `fpke_verify_level8_control`), and completes `FD11` authorization (`build_fd11_proof`) for `UDS 0x23` (`fpke_read_memory_0x23`) and `UDS 0x3D` (`fpke_write_memory_0x3d`).
- Embedded service applets undergo deterministic integrity self-checks (`verify_fpke_self_tests`) prior to execution.

---

## 3. Full Memory Readout (`can_fpke_full_read`, `can_fpke_read_region`)

### Fast `RSCAN0` Streaming (`0x6F1`)

- `build_fpke_can_stream_applet()` executes in `RH850/D1L` RAM, reading flash in **`1,024 B`** blocks and streaming CAN frames on `0x6F1` at ~**`26 KB/s`** (orders of magnitude faster than standard UDS memory reads).
- `BFLASH` (`96 KiB`) and `UFLASH` (`32 KiB`) are extracted via dedicated buffered helpers (`build_fpke_bflash_buf_applet`, `build_fpke_uflash_buf_applet`).

### Deterministic `DataFlash` Readout via `FACI Blank Check` (`fpke_read_dflash_blank_checked`)

- **Why it matters:** erased 4-byte `RH850/D1L` `DataFlash` cells return indeterminate ECC noise on direct bus reads. Flashing a noisy dump with an external programmer or parsing it offline can cause `EEL T01` to misinterpret erased pages.
- **How ContiTool solves it:** `build_fpke_dflash_bc_applet()` (`src/contitool/can/hw_applets.py`) invokes hardware `RV40F FACI Blank Check (0x71)` per 32-bit word, builds the `BCST` bitmask (`eel_faci_word_mask`), and normalizes all blank words to deterministic `0xFF` (`normalize_fpke_dflash_for_faci`). The resulting `64 KiB` `DataFlash.bin` is clean and directly usable with bench programmers.

---

## 4. `DataFlash` Updates, `SWRESA` Reset & Replacement Transfer

### Differential `DataFlash` Programming (`fpke_write_dflash_blocks_in_session`, `can_fpke_write_dflash`)

1. **Block diffing:** compares source and target `64 KiB` `DataFlash` images on `64 B` physical erase-block boundaries (`FACI` erase granularity) and updates only changed blocks.
2. **Hardware writer (`build_fpke_dflash_write_applet()`):** erases each modified `64 B` block and writes programmed 4-byte words via `RV40F FACI`, skipping blank `0xFFFFFFFF` words to preserve valid `Blank Check` state for `EEL T01`.
3. **Slow-adapter safeguard:** on latency-constrained `D-PDU` or `J2534` links, `FPKE_SLOW_ADAPTER_MAX_BLOCKS = 128` caps single-pass block writes with a clear warning so large updates can be staged safely.
4. **Hardware reset (`fpke_trigger_swresa_reset`):** invokes `build_fpke_swresa_reset_applet()`, writing the software-reset sequence to `SWRESA (0xFFF80A04)` so `EEL T01` and `NvM` reinitialize cleanly from flash.

### `EEL T01` Records, `A -> B` Transfer, Bench Coil & `BOLO / ODX`

- **`EEL T01` pool engine (`fpke_eel_layout`, `eel_parse_pool`, `eel_append_records`):** parses and appends logical records while maintaining 24-bit `eel_cs24` checksums and `eel_remask` word masks.
- **Cluster summary & `A -> B` migration (`extract_fpke_immo_passport`, `plan_fpke_a_to_b_transfer`, `transfer_fpke_donor_to_target`):**
  - Parses VIN, configuration of 8 `WFS5` partner entries (`FPKE_IMMO_PARTNERS`: `MSG_1..4`, `GSG`, `ELV`, `OCU`, `VTS`), transponder table (`parse_fpke_transponders`), Component Protection entries, derived remote radio-channel value `K_ffb = AES128_ECB_ENC(K_c, FPKE_FFB_C16)` (`fpke_derive_k_ffb`), and majority-voted distance counter (`vote_fpke_odometer`).
  - Generates a reviewable migration plan (`compare_fpke_immo_passports`, `format_fpke_transfer_plan`) that moves vehicle-specific records to a replacement cluster while keeping target display calibrations untouched.
- **Bench-coil transponder workflow (`fpke_coil_poll_transponder`, `fpke_extract_live_s0_s1_from_coil`, `fpke_prepare_additive_coil_learning`, `fpke_start_coil_key_learning`, `fpke_learn_next_key_on_coil`, `fpke_finish_coil_key_learning`):**
  - Interfaces with profile RAM coil state (`ram_s0_addr`, `ram_slots_flag_addr`, `ram_recog_state_addr`, `ram_last_key_id_addr`) and `EEL 0x67 / 0x68 / 0x69`, supporting `2E 02E1` MAC requests (`build_fpke_02e1_request`) and `2E 02F7` configuration payloads (`build_fpke_02f7_payload`) for additive slot learning.
- **`BOLO` bootloader, RSA & `ODX` signing:** `analyze_fpke_cflash_bootloader()`, `analyze_fpke_dflash_fbl_key()`, `apply_fpke_cflash_rsa_patch()`, `apply_fpke_dflash_fbl_rsa_key()`, and `sign_fpke_odx_datablock()` handle synchronized RSA public-key updates in `CFLASH` + `.FBL_RSAKEY @ 0xED00` and custom `ODX` block signing.

---

## 5. Code Organization

| File | Responsibility |
| :--- | :--- |
| `src/contitool/core/fpke.py` | `RH850/D1L` memory map, `EEL T01` parser, `FACI` normalization, `AES-128`, `K_ffb`, `02E1` MAC, `02F7` config, summary extraction, `BOLO / RSA / ODX`, distance voting, comparison & `A -> B` transfer. |
| `src/contitool/can/fpke.py` | `FpkeCanLink`, persistent session, `FPKE_PROFILES` (12 profiles), `fpke_detect_sw_profile`, shared `0x3C0` `CRC8H2F`, `0x6F1` fast streaming, differential `DataFlash` write, `SWRESA` reset, and coil workflows. |
| `src/contitool/can/hw_applets.py` | Hardware `RH850` `RV40F FACI` applets: `build_fpke_dflash_bc_applet()`, `build_fpke_dflash_write_applet()`, `build_fpke_swresa_reset_applet()`. |
| `src/contitool/core/dtc_fpke.py` | Bilingual (RU/EN) DTC lookup table for `17 FPK_E`. |
| `src/contitool/gui/screens/fpke.py` | `FpkeScreen`: full region readout, offline inspection, parameter editor, `A -> B` migration, bench-coil wizard, `BOLO / ODX`, and DTC viewer. |
| `src/contitool/cli/main.py` | CLI subcommands for `17 FPK_E` diagnostics, readout, inspection, migration, and flashing. |
