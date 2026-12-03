# Steering Column Lock `2B ELV / J764` (Marquardt `3Q0 905 861`)

[![Читать по-русски](https://img.shields.io/badge/lang-Русский-blue)](elv-steering-lock.md) • [Back to `docs/` index](README.md)

This document describes the **VAG MQB `2B ELV / ESCL / J764`** steering column lock (`Marquardt 3Q0 905 861`, **Renesas `V850ES/FJ3 uPD70F3624`**, `EV_ELVMarquMQBB`, SW `0032`): `EEELib` Data Flash format, `seed10` block encryption, `32 KiB` CAN readout, `K_5` recovery on custom-`seed10` (`37/47`) units, partner MAC `IDp` recovery over `WFS5 0x01B/0x01A`, UDS adaptation and Virgin reset (`2E 02E2` / `2E 02E1`), and code organization.

---

## 1. Hardware Platform & CAN Channels (`core/elv.py`, `can/elv.py`)

`2B ELV` sits on **Komfort CAN (`500 kbit/s`, `19 J533` channel `ch0`)**.

| Channel | TX (Host -> ELV) | RX (ELV -> Host) | Format / Notes |
| :--- | :---: | :---: | :--- |
| **Standard UDS ISO-TP** | `0x731` | `0x79B` | 11-bit, `FC` padding `0x55`; functional `0x700` |
| **Extended UDS ISO-TP (fallback)** | `0x17FC0231` | `0x17FE0231` | 29-bit fallback when 11-bit UDS does not respond on direct CAN |
| **Service memory read** | `0x1BFD8A0B` | `0x1BFD8A0A` | 29-bit: `<u32_le addr><u8 len 1..8> + "42B"` (`elv_build_dev_mem_read_frame`) |
| **WFS5 channel (`Kombi <-> ELV`)** | `0x01B` | `0x01A` | 11-bit authentication & 2-byte `IDp` partner MAC exchange |
| **Wakeup & cyclic status** | `0x1B000010`, `0x3DC`, `0x3C0` | `0x1B000031`, `0x17F00031`, `0x0656` | OSEK-NM wake, `Gateway_71` (`RPM=0, Speed=0`), `Klemmen_Status_01` (`CRC-8 0x2F`, `Kennung 0xC3`) |

Behind a `19 J533` gateway:
- UDS status, `2E 02E1`, `2E 02E2`, and DTC clearing run over standard 11-bit routing (`0x731 / 0x79B`);
- Data Flash readout (`0x1BFD8A0B/0A`), RAM `K_5` recovery, and `IDp` readout (`0x01B/0x01A`) require direct Komfort CAN or the **`J533` RAM-Bridge on `ch0`** with `GAFL` filter `ELV_BRIDGE_RX_FILTER` (`0x79B`, `0x17FE0231`, `0x1BFD8A0A`, `0x01A`).
- On primed D-PDU adapters, `(0x01B, 0x01A)` is registered in `PRIME_RAW_PAIRS` (`can/dpdu.py`).
- During UDS operations, `ElvCanLink` periodically emits `0x3DC Gateway_71` (`ENGINE_STOPPED`) so ELV sees `RPM = 0 / Speed = 0`.

---

## 2. `Data Flash` Layout (`EEELib`, `47` Records) & `seed10`

### Dump Formats & Active Pool Selection

- **Data Flash range:** `0xFCFF8000 .. 0xFCFFFFFF` (`32 KiB` logical space).
- ContiTool accepts both formats:
  - **compact `32 KiB`** (read over CAN `0x1BFD8A0B/0A`);
  - **programmer `64 KiB`** (`4 B` data + `4 B` slot marker, converted via `elv_raw64k_to_compact32k()` / `elv_compact32k_to_raw64k()`).
- Contains **two `16 KiB` pools (`Pool 0` and `Pool 1`)**; `_select_active_pool()` picks the active pool by valid directory count (`ELV_EEELIB_DIR_COUNT = 47`), active marker `0x55555555`, and pool counter.
- Critical blocks use triple redundancy (`ELV_TRIPLE_COPY_GROUPS`, 2-of-3 majority voting in `_select_valid_triple_copy()`):
  - **Block 00** (`0x0001 / 0x0069 / 0x00D1`): identity (`F187`, `F191`, `F1A3`, `F19E`, `FAZIT`);
  - **Block 01** (`0x0139`): SW version and application validity flags;
  - **Block 02** (`0x0181 / 0x0199 / 0x01B1`): lockout timers, error counters, `virgin_opens_left` (also polled live via `UDS 22 1108`);
  - **Block 04** (`0x0201 / 0x0219 / 0x0231`): 2-byte partner MAC **`IDp`**, 2-byte cluster **`IDac`**, `idac_state` (`0x00` auto-learn / `0x55` first challenge / `0xAA` locked), last `R`;
  - **Block 07 / 08**: serial number and coding;
  - **Block 31 / 32**: bolt state (`0x5A` locked / `0xC3` unlocked), cycle count, reset counter;
  - **Block 34** (`0x07D1 / 0x0809 / 0x0841`): **`VIN` (17 B)**, immobilizer key **`Slot A / K_5` (16 B)**, `PowerClass`, `Config`, `Brand`, **`Mode`** (`0x01` Virgin / `0x02` Adapted / `0xFF` Plant);
  - **IDs 19..38** (`0x03F9..0x06F1`): 20 stored DTC slots.

### Encrypted EEH Records & `seed10` (`37/47 CRC`)

- Of the `47` `EEELib` records, **37 are plaintext** (protected by Big-Endian `IEEE CRC-32` over `data || flags`) and **10 records** (`flags & 0x02`, including Blocks 02, 04, and 34) are additionally encrypted with `AES-128-ECB` using a per-`vaddr` key.
- Per-`vaddr` keys are derived in `elv_derive_eeprom_key(vaddr, seed10)` (48-bit nonlinear LFSR with ROM S-Box tables `_SBOX_1089D/AD/BD`) from a 10-byte `seed10` computed by firmware (`FUN_ram_00018304`) over PFLASH sector `0x0003FC00..0x0003FFFF` (`1 KiB`).
- Standard units filled with `0x17` yield `seed10 = 17 × 10` (`47/47 CRC`). Units with a non-default PFLASH sector show `37/47 CRC` until resolved:
  1. **Uniform auto-detection (`_resolve_dflash_seed10`):** tests all 256 uniform byte patterns (`0x00..0xFF`, prioritizing `0xFF`, `0x00`, `0x55`, `0xAA`).
  2. **Exact PFLASH derivation (`elv_extract_seed10_from_pflash`):** accepts full `256 KiB` PFLASH or standalone `1 KiB` `0x3FC00..0x3FFFF` sector dumps for full `47/47` decryption.
  3. **Strict fail-closed rule:** if any plaintext block fails CRC (not just encrypted EEH blocks), writes/adaptations abort (`_only_encrypted_eeh_failed()`).

---

## 3. Live Readout: `DFLASH`, `K_5` RAM Recovery & `WFS5` `IDp` Readout

### `32 KiB` Data Flash Read (`can_elv_read_dflash`)

1. Reads passport & status DIDs (`0x1105`, `0x1108`, `0x02ED`, `0x02EE`, `0x02EF`, `0x02E0`, `0x02F9`, `0x2C8B`, `0x1109`).
2. Reads `0xFCFF8000..0xFCFFFFFF` in 8-byte chunks via `0x1BFD8A0B -> 0x1BFD8A0A` (`read_dflash_32k()`).
3. Parses with `elv_parse_dflash()` and verifies `K_5` against live **`UDS 22 02F9`** (`elv_verify_02f9()`: `AES-128-ECB(K_5, LE32(CRC32(FAZIT[23] || VIN[17] || 02ED[10] || 02EE[10] || C_diag[4])) || CONST12)`, reply `0x82 || ct[3::-1]`).

### Two-Stage `K_5` Recovery on `37/47` Units (`_try_recover_block34_from_ram`)

When PFLASH is unavailable on custom-`seed10` SW `0032` units, ContiTool reads decrypted Block 34 from EEH RAM scratch buffers:
- **Stage 1 (passive, read-only):** reads triple-copy 56-byte scratch buffers `ELV_RAM_BLOCK34_ADDRS = (0xFFFFD4D5, 0xFFFFD53D, 0xFFFFD5A5)`, validating `flags 0x0B` and CRC-32.
- **Stage 2 (post-`UDS 11 02` boot window):** *why:* after boot completes, SW `0032` overwrites Copy 0 (`0xFFFFD4D5`) with Block 33. During the ~50–90 ms `EEL_CMD_REFRESH` startup window after `UDS 11 02` (`KeyOffOnReset`, allowed without SecurityAccess and with locked bolt `0x5A` at `RPM=0`), Copy 0 briefly holds freshly loaded Block 34. ContiTool captures 3 overlapping 8-byte slices (`0xFFFFD4E5`, `0xFFFFD4EC`, `0xFFFFD4F3`, verifying 1-byte overlaps `B[0]==A[7]` and `C[0]==B[7]`), reassembles `K_5`, and accepts it **only after live `22 02F9` MAC verification**.

### Partner MAC `IDp` (`2 B`) Recovery via `WFS5 0x01B -> 0x01A` (`_recover_idp_via_wfs5_casc`, `can_elv_read_idp`)

Active in **Adapted mode (`Mode 2`)** while the **steering bolt is locked (`0x5A`)** (SW `0032` does not reply when unlocked `0xC3`):
- Host sends an 8-byte `0x01B` `'casc'` challenge (`elv_build_wfs5_01b_casc_request`: `MAC[0..1] || (MAC[2..3] ^ IDac) || R[4]`, `MAC = LE32(CRC32(AES-128-ECB(K_5, 9CF7FEB7 || PC || "casc" || R || 0F1011)))`).
- ELV replies with `0x01A Type 3`: `0x03 || MAC'[0..1] || (MAC'[2..3] ^ IDp) || ... || state`, allowing `elv_verify_wfs5_01a_reply()` to recover `IDp`.
- **Dual confirmation:** requires **two independent random challenges `R1 != R2`** matching both 16-bit MACs and returning the identical 16-bit `IDp` (`2^-48` false-positive bound).
- **Read-only mode:** when `cluster_idac` is supplied (e.g. from an open `17` cluster in GUI) and `idac_state == 0xAA`, performs zero ECU writes (`mutated = False`).
- **Unknown-`IDac` mode (`allow_reset_idac=True`):** performs a read-only `0x01B` preflight before any write (ensuring link health and locked bolt `0x5A`), resets `IDac` via `2E 02E1 (04 80)`, runs the 2-step learn + verification, and restores `IDac -> 0x00` inside `finally:`.

---

## 4. Live Adaptation, Virgin Reset & Offline Rebuilding

- **Vehicle adaptation (`can_elv_adapt`, `can_elv_adapt_from_cluster`):**
  1. `_backup_and_resolve_current_k5()` backs up `DFLASH` first (on `37/47` units, accepts a `22 02F9`-verified explicit `current_k5` or runs RAM recovery).
  2. Sends the 52-byte **`2E 02E2`** payload (`elv_build_02e2_adapt_payload()`): `AES-128-ECB(current_k5, VIN[17] || new_k5[16] || PC || cfg || brand || 0x02 || 00×11) || BE32(CRC32(pt))`. ELV updates its identity/key, enters `Mode 2`, clears lockouts, and resets `idac_state -> 0x00`.
- **Virgin reset (`can_elv_virginize`):** sends the 52-byte `2E 02E2` Virgin payload (`elv_build_02e2_virgin_payload()`, `Mode 2 -> Mode 1`), keeping `virgin_k5` (default `current_k5`) so future CAN access stays authenticated.
- **Reset learned cluster `IDac` (`can_elv_reset_idac`):** sends 4-byte **`2E 02E1`** (`elv_build_02e1_payload`: `BE16(CRC16_CCITT(AES-128-ECB(K_5, 04 80 || C_diag[4] || CONST10))) || 04 80`), returning `idac_state` from `0xAA` to `0x00`.
- **Offline dump editing (`elv_adapt_dflash`, `elv_virginize_dflash`):** rebuilds all committed copies in the active `EEELib` pool (including triple copies of Blocks 34 / 04 / 02), preserving `32 KiB`/`64 KiB` format and `seed10`.
- **Bootloader check (`can_elv_check_bootloader`):** verifies `31 01 02 03` preconditions and `27 11/12` bootloader SA2 (`elv_bootloader_seed_to_key()`).

---

## 5. Code Organization

| File | Responsibility |
| :--- | :--- |
| `src/contitool/core/elv.py` | `EEELib` parser/rebuilder (`32 KiB`/`64 KiB`), `seed10` (`PFLASH` + auto-detect), nonlinear LFSR `elv_derive_eeprom_key`, `AES-128`, `22 02F9` MAC, `2E 02E1`/`02E2` builders, `WFS5 0x01A/0x01B`, `0x3C0` E2E, `elv_adapt_dflash`/`elv_virginize_dflash`, `17` cluster importer. |
| `src/contitool/can/elv.py` | `ElvCanLink` (`0x731/0x79B`, 29-bit fallback, `0x3DC` keepalive, `0x1BFD8A0B/0A`), `_managed_elv_session`, `_try_recover_block34_from_ram`, `_recover_idp_via_wfs5_casc`, `can_elv_status`, `can_elv_read_dflash`, `can_elv_read_idp`, `can_elv_adapt`, `can_elv_virginize`, `can_elv_reset_idac`, `can_elv_check_bootloader`. |
| `src/contitool/core/dtc_elv.py` | Complete 71-entry bilingual ODIS DTC table for `3Q0 905 861 SW 0032`. |
| `src/contitool/gui/screens/elv.py` | `ElvScreen`: status/dump viewer, `PFLASH` loader (`seed10`), `ElvReadIdpDialog`, cluster `17` adaptation, Virginize, DTCs. |
| `src/contitool/cli/main.py` | `contitool elv status | read-dflash | read-idp | adapt | virginize | reset-idac | check-bootloader | clear-dtc | inspect | virginize-dflash | adapt-dflash` (`--pflash`, `--seed10`, `--cluster-idac`, `--reset-idac`). |
