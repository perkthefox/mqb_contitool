# Instrument Cluster `17 Kombi VDD` (Continental `V850E2/Dx4`, `uPD70F3526`)

[![Читать на русском](https://img.shields.io/badge/lang-Русский-blue)](kombi-vdd.md) • [Back to `docs/` index](README.md)

This document describes the technical architecture of **ContiTool** support for the **VAG MQB `17 Kombi VDD`** analog instrument cluster (`EV_DashBoardVDDMQBAB`, **Renesas `V850E2/Dx4` `uPD70F3526`**): `DataFlash` and `EEL` pool layout, supported firmware profiles, pure 11-bit `UDS` communication, non-volatile memory readout and update, cluster data migration, and code organization.

---

## 1. Hardware Platform, CAN Bus & Supported Profiles

- **Microcontroller:** Continental **Renesas `V850E2/Dx4` (`uPD70F3526`)** — `3 MiB` `CodeFlash` + `32 KiB` physical `DataFlash` (`0x02000000..0x02007FFF`, 16 × `2 KiB` virtual blocks with hardware blank-check mirror at `0x02100000`).
- **Platform gating (`is_kombi_ident`, `kombi_support_info`):** restricted to Continental VDD MQB clusters (`EV_DashBoardVDDMQBAB`); Johnson Controls / Visteon, Bosch, MQB-Evo, and digital FPK/AID clusters are automatically rejected before bus writes.
- **CAN transport (`11-bit UDS`):**
  - Request: **`0x714`**, response: **`0x77E`** (`ISO-TP`, `500 kbit/s`).
  - Every `17 Kombi VDD` read, write, and diagnostic workflow uses **standard 11-bit UDS**, so it works identically **both directly on the bench and behind a stock `19 J533` gateway** without starting the J533 RAM bridge.
  - On bench setups, NM wake and `Klemmen_Status_01 (0x3C0)` frames are sent with valid `CRC8H2F` protection.

### Verified Software Profiles (`KOMBI_SW_PROFILES`, `src/contitool/core/kombi.py`)

| Profile (SW) | Typical Part Numbers | EEL Record Count | NvM Offset (`nvm_block_delta`) | `SA1` Constant (`10 4F`) | Write-Enable Mode |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`0310`** | `5NA 920 740 B` and variants | `132` | `0` | `+0xB80B` | `direct_0x3d_ef00684b` |
| **`0312`** | `5F0 920 750 E`, `5F0 920 759 E` | `132` | `0` | `+0xB80B` | `direct_0x3d_ef00684b` |
| **`2210`** | `5E0 920 861 B` and variants | `130` | `-1` | `+0x4E87` (`20103`) | `fde3_sl7_restore` |
| **`2220`** | `8V0 920 860 E` and variants | `130` | `-1` | `+0x4E87` (`20103`) | `fde3_sl7_restore` |

Additional firmware RAM staging addresses for `NVM 0x5C` are tracked in `KOMBI_KNOWN_STAGING_ADDRS` (`6421`, `6420`, `4090`, `4270`, `0570`, `6423`, `4291`).

---

## 2. `DataFlash` Layout & Dump Formats (`32 KiB` vs. `64 KiB`)

### Physical & Programmer Formats (`normalize_kombi_dflash_input`)

1. **Physical `32 KiB` image (`0x8000` B):** 16 × `2,048` B `EEL` virtual blocks (`0x02000000..0x02007FFF`), matching direct UDS readout.
2. **Programmer `64 KiB` image (`0x10000` B):** V850 bench programmer interleaved layout storing `[data_u32_le, blank_flag_u32_le]` pairs. `unpack_kombi_physical_dflash()` extracts the clean `32 KiB` physical payload while tracking unprogrammed words.
3. **Dual-generation `EEL` parser (`kombi_eel_layout`, `unpack_kombi_logical_eel`):**
   - Handles both classic `EEL` virtual-block headers (erase counter at `hdr[7]`) and `EEL T05` headers (erase counter at `hdr[5]`).
   - Reconstructs the latest valid logical record for every `EEL` ID across the ring pool.

### Key Logical `EEL` Records

| `EEL` ID | Contents | Verification & Update Notes |
| :---: | :--- | :--- |
| **`0x0030`** | Primary vehicle configuration & identification record (`VIN`, cluster parameters) | Protected by `CRC-16/CCITT-FALSE` (`kombi_crc16_ccitt`), recomputed automatically on edit |
| **`0x0060`** | Distance counter (`km // 2`) | Live updates synchronize RAM, `DPOOL`, and Retention RAM so values persist across reboot |
| **`0x0067` / `0x0068` / `0x0069`** | Transponder table & radio-channel slot records | Support guided bench-coil transponder pairing (`S0`/`S1`) and additive slot updates |
| **`0x006B` / `0x006D`** | Component Protection records (`GFA` / `IKA`) | Included in cluster summary reports and `A -> B` replacement transfers |

---

## 3. Diagnostic Session `SL 7` Sequence (`src/contitool/can/kombi.py`)

Memory readout and service updates use a 4-step pure-UDS sequence on `0x714 / 0x77E` (`kombi_ensure_sl7`):

1. **Session status check (`kombi_check_sl7`):** queries the active diagnostic level. If an `SA1` lockout delay (`NRC 0x37`) is active, `kombi_clear_sa1_delay_timer()` applies `KOMBI_SA1_LOCKOUT_RESET_DELTA = 0x62EF` (`25327`).
2. **Stage `NVM 0x5C` into RAM:** enters diagnostic session `10 60` and writes `2E FD 11 08 00` so firmware populates `NVM 0x5C` at the profile's `ram_staging_addr`.
3. **Development session `10 4F` + `SA1` (`27 03 / 27 04`):** computes the response with the profile constant (`+0xB80B` on `0310/0312` or `+0x4E87` on `2210/2220`) and reads the 20-byte service token via `UDS 0x23` (`ReadMemoryByAddress`) at `ram_staging_addr + 0x28` (`kombi_extract_sl7_key`).
4. **`FD11` authorization (`kombi_authenticate_fd11`):** completes `2E FD 11 03` / `2E FD 11 04`, enabling `UDS 0x23` and `UDS 0x3D` memory services for the active session.

---

## 4. `DataFlash` Readout, Updates & Replacement Migration

### Full Readout (`can_kombi_full_read`)

- `kombi_read_raw_physical_dflash_in_session()` reads all `32 KiB` of physical `DataFlash` (`0x02000000..0x02007FFF`) via `UDS 0x23` (`0xEF00BB00`).
- `kombi_read_all_eel_in_session()` additionally reads all logical `EEL` entries (`130` or `132` IDs depending on profile) directly from firmware RAM buffers, cross-checks them against the physical dump, and saves artifacts to the session folder.

### Differential Updates (`can_kombi_write_dflash`)

1. Computes the minimal list of changed `EEL` entries (`extract_kombi_eel_updates`, `summarize_kombi_dflash_changes`).
2. For write-protected records, `kombi_temporary_immo_mode0()` temporarily switches the cluster state flag to service mode `0`:
   - on `0310 / 0312` via direct `UDS 0x3D` (`direct_0x3d_ef00684b`);
   - on `2210 / 2220` via `fde3_sl7_restore`.
   The original state is unconditionally restored inside `finally:`.
3. Modified `EEL` entries are written through `UDS 0x3D` (`0xEF00BB02`), followed by `kombi_nvm_reload_block()` (accounting for `nvm_block_delta`) so the `NvM` RAM cache matches `DataFlash` immediately.
4. **Cluster replacement transfer (`plan_kombi_a_to_b_transfer`, `transfer_kombi_donor_to_target`):** migrates vehicle identification, configuration, Component Protection, transponder slots, and distance data from the original dump into the replacement cluster dump while preserving the replacement cluster's hardware calibrations.
5. **Bench-coil transponder workflow (`kombi_extract_live_s0_s1_from_coil`, `kombi_prepare_additive_coil_learning`, `kombi_finish_coil_key_learning`):** supports reading live `S0/S1` coil responses and adding new transponders without erasing existing learned slots.

---

## 5. Code Organization

| File | Responsibility |
| :--- | :--- |
| `src/contitool/core/kombi.py` | Firmware profiles (`KOMBI_SW_PROFILES`, `KOMBI_KNOWN_STAGING_ADDRS`), `32 KiB` / `64 KiB` `DataFlash` normalization, `EEL` (classic & `T05`) parsing, `CRC-16/CCITT-FALSE`, editing, diffing, and `A -> B` migration. |
| `src/contitool/can/kombi.py` | Live `0x714/0x77E` UDS routines: `SL 7` entry, `SA1` timer reset, `DataFlash` & full-EEL readout, guarded write mode, `NvM` block reload, and bench-coil workflows. |
| `src/contitool/core/dtc_kombi.py` | Bilingual (RU/EN) DTC lookup table for `17 Kombi VDD`. |
| `src/contitool/gui/screens/kombi.py` | `KombiScreen`: live readout, offline `32/64 KiB` inspection, parameter editor, `A -> B` migration wizard, transponder pairing, and DTC viewer. |
| `src/contitool/cli/main.py` | CLI subcommands for `17 Kombi VDD` diagnostics, readout, inspection, and flashing. |
