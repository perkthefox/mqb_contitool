# Adaptive Cruise Control Radar `13 ACC Radar` (Bosch `MRRevo14F` Gen1 / Gen2 & `MRR1Plus`)

[![Читать по-русски](https://img.shields.io/badge/lang-Русский-blue)](mrr-acc-radar.md) • [Back to `docs/` index](README.md)

This document details **Bosch MQB `13 ACC / J428`** radar support in **ContiTool** across **Gen 1 (`MRRevo14F Gen1`, NXP `MPC5674K`, `3Q0 907 572 A/B/C`)**, **Gen 2 (`MRRevo14F`, NXP `MPC5675K`)**, and **`MRR1Plus` (`VW372`, `5Q0 907 572 A..K`)** units: memory maps, SRAM & MMU `TLB1` workspaces, `UDS`, `XCP`, and `0x77E` fast-transfer protocols, `C90FL` sector flashing via `DB_99ERASEROUTI`, Component Protection (`CP`), `SWaP / FSC` activation (including `DID 0x3C00` and `legacy_3c01` healing), pure-UDS `.frf` / `.odx` (`FBLv`) flashing, and code organization.

---

## 1. Hardware Platforms & Profile Classification (`core/mrr.py`)

### Verified Bosch MRR Profiles (`MRR_PROFILES`)

| Gen | Family | MCU (PowerPC VLE) | ASAM/ODX (`F19E`) | SW Profile | Unit PN (`F187`) | `CFLASH` | App (`0x30000+`) | `SRAM` | `ram_safe_end` | Stack Canary |
| :---: | :--- | :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **Gen 1** | `MRRevo14F Gen1` | `MPC5674K` (`e200z7d`) | `EV_ACCBOSCHVW48X` | `0130` | `3Q0907572A` | `1.5 MiB` | `0x150000` | `384 KiB` | `0x4005E000` | `0x4005E000` |
| **Gen 1** | `MRRevo14F Gen1` | `MPC5674K` | `EV_ACCBOSCHVW48X` | `0192` | `3Q0907572B` | `1.5 MiB` | `0x150000` | `384 KiB` | `0x4005E000` | `0x4005E000` |
| **Gen 1** | `MRRevo14F Gen1` | `MPC5674K` | `EV_ACCBOSCHVW48X` | `0194` | `3Q0907572B` | `1.5 MiB` | `0x150000` | `384 KiB` | `0x4005E000` | `0x4005E000` |
| **Gen 1** | `MRRevo14F Gen1` | `MPC5674K` | `EV_ACCBOSCHVW48X` | `0196` | `3Q0907572C` | `1.5 MiB` | `0x150000` | `384 KiB` | `0x4005E000` | `0x4005E000` |
| **Gen 2** | `MRRevo14F` | `MPC5675K` (`e200z7d`) | `EV_ACCBOSCHVW416` | `0682` | `3QF907561D` | `2.0 MiB` | `0x1D0000` | `512 KiB` | `0x4007E000` | `0x4007A000` |
| **Gen 2** | `MRRevo14F` | `MPC5675K` | `EV_ACCBOSCHVW416` | `X720` | `5Q0907572M` | `2.0 MiB` | `0x1D0000` | `512 KiB` | `0x4007E000` | `0x4007A000` |
| **Gen 2** | `MRRevo14F` | `MPC5675K` | `EV_ACCBOSCHVW416` | `0771` | `5Q0907572R` | `2.0 MiB` | `0x1D0000` | `512 KiB` | `0x4007E000` | `0x4007A000` |
| **Gen 2** | `MRRevo14F` | `MPC5675K` | `EV_ACCBOSCHVW416` | `0780` | `5Q0907572S` | `2.0 MiB` | `0x1D0000` | `512 KiB` | `0x4007E000` | `0x4007A000` |

### Platform Guards

- **`MRR1Plus` / `VW372` Family (`EV_ACCMRRBOSCHVW372` / `EV_ACCBOSCHVW372`, e.g., `5Q0907572A..K`):** classified as Bosch (`bosch_family=True`, `verified=False`, `family="MRR1Plus"`). Supports UDS diagnostics, `XCP SHORT_UPLOAD` memory/DFLASH0 reads (via dedicated Login `20976`), and UDS `2E 00BE / 00BD` key writes; Code Flash patching and MRRevo14F Gen1/Gen2 FRF cross-flashing are blocked.
- **Non-Bosch Platforms (`2Q0`, `5WA`, `7N0`, `CONTI`, `ARS`):** `_require_bosch_mrr_platform()` and `_precheck_mrr_platform_before_bridge()` (checked over native UDS before starting the J533 RAM-bridge) permit UDS passport/status/DTC only and block XCP and flashing.
- **Profile Override Guard (`_require_matching_mrr_sw_profile`):** refuses SRAM/Flash writes when a manual `sw_profile` mismatches live `F189` (unless `force=True`).

---

## 2. Memory Maps, `DFLASH0 Fee` & MMU `TLB1` Workspaces

### Flash & SRAM Regions

- **`CFLASH`:** `FBLv` bootloader occupies `0x00000000..0x0002FFFF` (`192 KiB`; `ECU_BOOT_SUM` is computed over `0x00008000..0x00009FFF` via 4×32-bit BE carry-propagating addition; FAZIT ASCII sits at `0x02D6..0x02EC`), application starts at `0x00030000`. `C90FL` sector layout: `20` sectors on `MPC5674K` (`C90FL_SECTORS_5674K`), `22` sectors on `MPC5675K` (`C90FL_SECTORS_5675K`, adding 256 KiB sectors at `0x180000` and `0x1C0000`).
- **`DFLASH0` (`0x00800000`, `64 KiB`):** two 32 KiB AUTOSAR `Fee` clusters (`+0x0000`, `+0x8000`) with a 24-byte header and 8-byte directory entries growing downward from `+0x7FF8`. Key blocks (`mrr_parse_dflash_fee()`): `0x2A` (`IKA`), `0x2B` (`PRNG seed`), `0x2C` (`KS_META`, decrypting to `aabbccdd55555555555555`), `0x2D` (`GFA`), `0x40` (cached `ECU_BOOT_SUM` + `00BE`/`00BD` counters). Also supports legacy `xor-ff-nvm` and `ShadowFlashSecret_t` (`+0x4000`/`+0xC000`).

### Why Gen 1 and Gen 2 Use Different `TLB1` Pages (`TLB1[0x0B]` vs `TLB1[0x04]`)

- **Gen 1 (`MPC5674K`, `TLB1[0x0B]` — `0x40020000..0x4003FFFF`, `128 KiB`):**
  - `0x40039800` (`driver_control_addr`), `0x40039900` (`fast_write_ram_driver`), `0x40038800` (`fast_read_ram_driver` & `flash_sector_driver_addr`), `0x40058000` (`stage_buffer_addr`, `64 B`).
  - `DB_99ERASEROUTI` (`16 KiB`, linked at `0x4005C000..0x4005FFFF`) is staged physically at `0x4005C000` (lower 8 KiB) and `0x4005A000` (upper 8 KiB) and mapped via `TLB1[0x12]`/`TLB1[0x13]`, preserving the user stack canary at `0x4005E000`.
- **Gen 2 (`MPC5675K`, `TLB1[0x04]` — `0x40060000..0x40061FFF`, `8 KiB`):**
  - *Why relocated out of `TLB1[0x15]` (`v2.3.0-rc14`):* `0x40053410..0x4005FE8B` inside `TLB1[0x15]` holds the live 40-element radar track array; overwriting an element's `+0x34C` pointer caused immediate ECU resets. The unused 8 KiB page **`TLB1[0x04]` (`0x40060000..0x40061FFF`)** has zero code or data references across `0682 / X720 / 0771 / 0780`.
  - `TLB1[0x04]` layout: `0x40060000` (`driver_control_addr`), `0x40060100` (`fast_write_ram_driver`), `0x40060700` (`stage_buffer_addr`, `64 B`), `0x40060800` (`flash_sector_driver_addr`), **`0x40061800` (`fast_read_driver_addr`)**.
  - `DB_99ERASEROUTI` (linked at virtual `0x4007C000..0x4007FFFF`) is staged physically at `0x40068000` and `0x4006A000` and mapped via `TLB1[0x12]`/`TLB1[0x13]`.

---

## 3. CAN Channels, `XcpGate` Activation & `XCP` Authentication

| Channel | CAN ID | Width | Role |
| :--- | :---: | :---: | :--- |
| **UDS ISO-TP** | `0x757` -> `0x7C1` | 11-bit | Diagnostics & `FRF` (`FBLv`) flashing; functional `0x7DF` |
| **ASAM XCP** | `0x1BFEBA00` -> `0x1BFEBA01` | 29-bit | XCP CTO/DTO + 64-byte batch RX frames during fast-write/flash |
| **Fast CAN (`READY` / stream)** | `0x77E` | 11-bit | Burst readout (up to 64 frames/call, ~25 KiB/s) & write/flash READY beacons |
| **Component Protection (`KS`)** | `0x17FC0157` / `0x17FE0157` / `0x17FE0257` | 29-bit | Runtime CP channel |
| **Wakeup** | `0x1B000010` + `0x3C0` | 29/11-bit | NM + 2 valid `CRC8H2F` `KL15` frames (`MrrCanLink.send_wake_pulse()`) |

**Why live `CFLASH` flashing requires Direct CAN or the `J533` RAM-Bridge:** native `19 J533` Application routing forwards `0x757/0x7C1` and `0x1BFEBA00/01` (enabling slow XCP reads and pure-UDS `FRF` flashing), but **never forwards 11-bit `0x77E`**. In bridge mode, `_managed_mrr_session()` auto-probes `ch2 -> ch0 -> ch1 -> ch5`, installs `GAFL` filter `MRR_BRIDGE_RX_FILTER` (`0x7C1`, `0x77E`, `0x1BFEBA01`), and raises `idle_limit` to `160,000,000` iterations to cover silent 256 KiB sector erases.

### `XcpGate` (`DID 0x0902`) & XCP Unlock

1. `ensure_xcp_enabled()` tries `xcp_connect_and_unlock(timeout=0.5)` first; if closed, runs `enable_xcp_gate_uds()`:
   - Enters `10 03`, unlocks UDS SA1 (`27 03 / 27 04`, `key = (seed + addend) & 0xFFFFFFFF`):
     - **`20976` (`0x51F0`)** for `EV_ACCMRRBOSCHVW372` / `EV_ACCBOSCHVW372`;
     - **`24085` (`0x5E15`)** for `VW48X` / `VW416`.
   - On `NRC 0x35`, fallback to Bosch session `10 4F` (`0x11C67`) is restricted to `0192` with login `24085`, preventing a second bad key from triggering the 10-minute `NRC 0x36/0x37` lockout.
   - Writes `2E 09 02 (orig | 0x08)` (persistent `XcpGate` bit).
2. `xcp_connect_and_unlock()`: `DISCONNECT (FE)` -> `CONNECT (FF)` (filtering stale disconnect ACKs) -> unlocks resources `0x01` (CAL/PAG) and `0x04` (PGM/STIM) via `GET_SEED (F8)` (BE32) -> `mrr_xcp_compute_key()` (7-round LFSR with `0xFB312378`) -> `UNLOCK (F7 04 <LE32>)`.

---

## 4. Memory Readout & `C90FL` Flash Programming Engine

### Readout: `SHORT_UPLOAD` & Fast `0x77E` Burst Driver

1. **Standard `XCP SHORT_UPLOAD (0xF4)` (`xcp_read_memory`):** reads `1..7` B per frame; works across all links including D-PDU and native J533 routing.
2. **Fast `0x77E` burst driver (`xcp_read_fast_regions` + `mrr_build_fast_read_ram_driver`, ~25 KiB/s):**
   - Enabled on Gen 1 (`TLB1[0x0B]`) and Gen 2 (`TLB1[0x04]`) over direct CAN, J533 bridge, or D-PDU RawMode (`every_id_raw=True`, VAS 6154A / VNCI).
   - **Harvard L1 I-Cache Isolation:** the `e200z7d` core has a split L1 I-cache that does **not** snoop XCP `DOWNLOAD (0xF0)` writes to SRAM. Placing `fast_read_ram_driver` at a disjoint address (`0x40061800` Gen 2 / `0x40038800` Gen 1) separate from `fast_write_ram_driver` (`0x40060100` / `0x40039900`) guarantees stale fast-read instructions are never executed when fast-write is uploaded next.
   - Pre-hook SRAM bytes (`xcp_synch_slot`, `ctrl_addr`, `drv_addr`) are spliced back into SRAM dumps so captured images stay uncontaminated.
   - First-chunk failure (`chunks_ok == 0`) cleanly restores SRAM in `finally:`, sets `_fast_read_failed = True`, and automatically falls back to `SHORT_UPLOAD`.
3. **Hardware Checksum (`verify_region_checksum`):** verifies via `XCP BUILD_CHECKSUM (0xF3, ADD_44)` in blocks strictly `<= 0x0400` (`1,024` B, Bosch MRR firmware limit), re-syncing `SET_MTA (0xF6)` on retries.

### Enabling SRAM Execution (`xcp_configure_sram_exec`)

`MPC5674K/5675K` SRAM is non-executable by default. `xcp_configure_sram_exec()` stages a `TLB1` descriptor at `ctrl_addr + 8` and calls the firmware's own `mmu_dispatch_wrapper -> mmu_load_single_entry` via `XCP SYNCH (0xFC)` to toggle permissions between `0x37` (RWX) and `0x07` (RW). On Gen 2 it temporarily sets `0x40000748` and loop sentinel `0x40068C08 = 0xFF000000`; `finally:` strictly restores `ptr_addr -> sentinel_addr -> xcp_r3_arg_state` without hiding primary exceptions.

### Fast RAM Streaming & `C90FL` Sector Flashing (`xcp_flash_write_sectors`)

1. **Fast RAM write driver (`mrr_build_fast_write_ram_driver`):**
   - Streams 4,096 B chunks in 8-frame (`64` B) batches (`0x77E READY` <-> `0x1BFEBA00`), issuing `dcbf` per 8 B and full L1 I-cache invalidation (`L1CSR1.ICINV`) before return.
   - **PowerPC EABI Stack Frame (`0x40` B, issues #225/#230):** reserves `[r1 + 0x04]` exclusively for callee `bl sbc_wd_poll` LR save and stores saved `r6 (dst)` at `[r1 + 0x10]` (preventing `0x4006022C` return-address clobber on retry). `wait_rx` loop timeout is `0x00200000`.
   - **Watchdogs:** disables interrupts (`wrteei 0`) and internal `SWT (0xFFF3C000)`, invoking `sbc_wd_poll` every `65,536` loops to service the external Bosch SBC watchdog over `DSPI2 (0xFFF98000)` whenever elapsed timebase `>= 0x0017597E` ticks.
   - **Passive stream quiesce on abort (`_quiesce_aborted_sram_stream`):** if an SRAM upload aborts while the ECU driver is still executing (`_stream_left_ecu_active`), the `finally:` cleanup path passively awaits the XCP `0xFF/0xFE` exit DTO (up to `6 s`, returning immediately on `bus.spent`) before sending `SET_MTA` to restore SRAM, preventing `SET_MTA` frames from being consumed as stream payload.
2. **Flash sector driver (`mrr_build_flash_sector_write_driver` + factory `DB_99ERASEROUTI`):**
   - Embedded 16 KiB Bosch HIS driver (`DB_99ERASEROUTI`, SHA-256 verified) is uploaded to `flash_drv_low` **last** (inside `reporter.uninterruptible()`) and restored **first** in `finally:`, minimizing KS/NvM overlap and ensuring `0x40068C08` is restored before `xcp_configure_sram_exec(False)` on Gen 2.
   - In-ECU sequence: full SRAM D-cache flush (`dcbf`) -> disable L1 caches -> remap `TLB1[0x12/0x13]` & `TLB1[0x00]` -> `flash_init`, `flash_unlock_all`, `flash_sector_map`, `ssd_flash_erase`, `ssd_blank_check` (passing `sector_driver_addr + 4` = `sbc_wd_poll` as the HIS watchdog callback) -> stream 64 B batches into `stage_buffer_addr` -> `ssd_flash_program` + `ssd_program_verify` -> `flash_lock_all` -> restore `BIU`, `FlexCAN`, `TLB1`, L1 caches, and `SWT`.
   - Verifies the 8-byte `user_stack_canary_addr` before and after flashing.
3. **Post-flash verification:**
   - Direct CAN / bridge / D-PDU RawMode (`every_id_raw=True`): full `0x77E` fast-read + `BUILD_CHECKSUM` + exact SHA-256 comparison (`verify_mode="full_readback"`).
   - Non-RawMode D-PDU / fallback: full 1 KiB `XCP BUILD_CHECKSUM` pass + changed-byte & head/tail `SHORT_UPLOAD` spot-readback (`_mrr_changed_spot_spans`, `verify_mode="xcp_build_checksum"`).

---

## 5. Component Protection (`CP`), `SWaP / FSC` Activation & `.frf` Flashing

### Component Protection (7 `CFLASH` Sites + Live Counter Reset)

- **7 sites (`MRR_PROFILES[*]["patches"]`):** `KS_GetCpActive -> 0`, `KS_Auth` branch NOP, `KS_State_AuthFail -> se_blr`, `KS_State` counter increment suppressed, `KS_KeyMgr_IsVirginIKA -> 0`, `KS_KeyMgr_IsGfaMissing -> 0`, and zeroed `FiM` event masks (`25`/`30` B), touching only 2 sectors (`cp_affected_sectors`).
- **Live CP counter reset (`_mrr_reset_cp_counter_via_ks`):** Gen 1 writes `1` to `sram_auth_success_trigger_addr`; Gen 2 writes `sram_ks_auth_success_fn` to `sram_ks_state_addr` and `trigger = 0` to `sram_auth_success_trigger_addr` (with `verify=False` because the 10 ms KS task transitions immediately), polls `sram_cp_counter_addr == 0`, waits `0.15 s` for DFLASH0 Fee commit, and restores both addresses in `finally:`.
- **UDS key pairing (`can_mrr_write_keys`):** 34-byte containers via `2E 00BE` (`IKA` first) then `2E 00BD` (`GFA` second), auto-clearing `cp_counter >= 0x23` lockout via KS reset if needed.

### `SWaP / FSC` Activation & `DID 0x3C00`

- **Gen 1 (`9` sites):** 6 edits in `SWaP_MainFunction` (packages `0, 1, 2, 4, 5, 6` in `MRR_GEN1_SWAP_PACKAGES` + Dem suppression) + 3 `UDS 22 3C 00` callbacks (`FES_3C00_Prepare`, `GetLen` `35 B`, 52-byte `GetData` VLE stub reporting `0xFF` active / `0xB0` inactive, with 1-click upgrade from legacy 50-byte `0x0B` stubs).
- **Gen 2 (`22` canonical sites + `legacy_3c01` auto-healing):**
  - `17` fixed edits relative to `coord_base_pa` (Dem suppression & `FES`/`KS` readiness);
  - site `18` (`+0x498`): `CheckBaseActivation == 1`;
  - site `19` (`+0x344`): 82-byte VLE stub (`mrr_build_gen2_swap_group_stub(g0, g1, g2, g3)`) activating 4 independent groups (`1000900x..1000930x`) with status `0x4F`/`0xFF`;
  - sites `20..22` (`uds_3c00`): `DID 0x3C00` `ConditionCheckRead` (`cond_pa`), `ReadDataLength` (`len_pa`, `5 * active_groups`), and 56-byte `ReadData` (`data_pa`);
  - **`legacy_3c01` healing (`0682`, `X720`, `0771`):** detects `v2.3.0-rc14` stubs written into `DID 0x3C01` (`legacy_3c01_detected -> "partial"`) and restores all 3 `0x3C01` callbacks to stock under a separate `legacy_healed` list so canonical `total_points` remains `22`.

### Pure-UDS `.frf` / `.odx` Flashing via `FBLv` (`can_mrr_flash_frf`)

- Runs over **standard UDS** (direct OR native `J533` gateway routing — no XCP or RAM-bridge required), preserving `DFLASH0`.
- `mrr_frf_decrypt()` decrypts `.frf` files up to `16 MiB` using the 4,095-byte VW key table, decompresses LZSS (`0xA0`, `mrr_lzss_a0_decompress`), and verifies `CRC-32` plus 128-byte `FBLv RSA-1024 (SHA-1, e = 3)` signatures on both `DB_99ERASEROUTI` (`16 KiB`) and `DB_10FLASHDATA`.
- 6-step `10 02` flow: `27 11/12` (`mrr_fblv_compute_key()`, 7-round SA2) -> zero fingerprint `2E F1 5A` -> upload `DB_99ERASEROUTI` (`34/36/37` + `31 01 02 02`) -> erase `31 01 FF 00 01 10` (inside `uninterruptible()`) -> upload `DB_10FLASHDATA` + verify sig/CRC + `31 01 FF 01` -> reset `11 01` and confirm exit from `FBLv` (`F186 != 0x02`).
- **Recovery mode (`recovery_mode=True`, `_enter_mrr_fblv_recovery_session`):** for units with interrupted application flash or watchdog boot loops, skips full passport polling after a fast `0.5 s` `F187` probe and polls `0x757: 02 10 02` rapidly (`~15 ms` cadence, up to `30 s`), handling `7F 10 78` (`responsePending`) and draining duplicate `50 02` replies to catch the short `FBLv` power-on window.

---

## 6. Code Organization

| File | Responsibility |
| :--- | :--- |
| `src/contitool/core/mrr.py` | `MRR_PROFILES`, `C90FL` geometry, `DFLASH0 Fee` parser, crypto (`mrr_xcp_compute_key`, `mrr_fblv_compute_key`, `ECU_BOOT_SUM`), CP & SWaP inspection/patching (`uds_3c00`, `legacy_3c01`), built-in VLE assembler (`_VleBuilder`) & RAM/Flash driver generators, `DB_99ERASEROUTI`, MRR `.frf` / `.odx` parser & validator. |
| `src/contitool/can/mrr.py` | `MrrCanLink`, J533 RAM-bridge orchestration (`_managed_mrr_session`), `XcpGate`, XCP read/write/verify, `xcp_configure_sram_exec`, `xcp_read_fast_regions`, `xcp_flash_write_sectors`, `_mrr_reset_cp_counter_via_ks`, high-level `can_mrr_*` workflows. |
| `src/contitool/core/frf.py`, `frf_key.py` | `19 J533` gateway `.frf` / `.odx` decryption & signature validation. |
| `src/contitool/core/dtc_mrr.py` | ~575 bilingual ODIS DTC entries for `13 ACC Radar` (`BV_AdaptCruisContrUDS`). |
| `src/contitool/gui/screens/mrr.py` | `MrrScreen` (`cp_keys`, `memory`, `status`, `dtc` tabs), CP/SWaP/FRF confirmation dialogs, offline dump inspection. |
| `src/contitool/cli/main.py` | `contitool mrr status | swap-status | read-keys | write-keys | read-mem | flash-frf | cp-off | cp-restore | swap-on | swap-restore | reset-cp-counter | inspect | patch-cp | patch-swap`. |
