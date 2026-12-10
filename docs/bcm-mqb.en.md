# Central Electrics `09 BCM / J519` (Continental `MPC5607B`)

[![Читать по-русски](https://img.shields.io/badge/lang-Русский-blue)](bcm-mqb.md) • [Back to `docs/` index](README.md)

This document explains how **ContiTool** communicates with the **VAG MQB `09 BCM / J519`** body control module (`Continental 5Q0 937 084 / 085 / 086 xx`, **NXP PowerPC `MPC5607B`**): CAN channels, verified firmware profiles, Component Protection key readout and writing (`IKA` / `GFA`), remote key (`FFB`) adaptation, automatic session report persistence, privacy rules, and code organization.

---

## 1. Hardware Platform, CAN IDs & Verified Profiles

**`09 BCM`** sits on **Komfort CAN (`500 kbit/s`, `19 J533` channel `ch0`)**. ContiTool supports **Continental `MPC5607B`** units (`bcm_is_non_continental()` rejects Bosch/MQB-Evo and non-Continental variants).

### CAN Channels (`src/contitool/core/bcm.py`)

| Channel | TX (Host -> BCM) | RX (BCM -> Host) | Format / Notes |
| :--- | :---: | :---: | :--- |
| **Standard UDS ISO-TP** (`CanTp Ch 0`) | `0x70E` | `0x778` | 11-bit, strict `DLC = 8` with `0xAA` padding; functional `0x700` |
| **WFS / FFB Channel** (`CanTp Ch 3`) | `0x17F8140E` | `0x17FA0E14` | 29-bit ISO-TP (`17 Kombi <-> 09 BCM`, `80 01` / `80 02`) |
| **KS / CP Channel** (`CanTp Ch 2`) | `0x17FC010E` | `0x17FE010E` | 29-bit ISO-TP (`19 J533 <-> 09 BCM`) |
| **XCP (default)** | `0x1BFC7600` | `0x1BFC7601` | 29-bit (`ea_0511`, `dg_0312`, `bq_0212`, `bl_0175`, `ac_0137`, `s_0112`) |
| **XCP (SW `0273`)** | `0x1BFC6C00` | `0x1BFC6C01` | 29-bit (`dd_0273`) |
| **Direct Komfort CAN wake** | `0x17F00010`, `0x3C0` | — | Komfort CAN NM wake + `Klemmen_Status_01 (Kl.15 = 1)` |

Behind a `19 J533` gateway:
- status diagnostics (`can_bcm_status`) and UDS CP key writes (`can_bcm_write_keys`) work over standard 11-bit routing (`0x70E / 0x778`);
- reading `GFA` / `IKA` / `K_ffb` and adapting `FFB` keys require 29-bit `XCP` and `WFS Ch 3` frames, so ContiTool automatically starts the **`J533` RAM-Bridge on `ch0`** with hardware `GAFL` filter `BCM_BRIDGE_RX_FILTER` (`0x778`, `0x17FA0E14`, `0x1BFC7601`, `0x1BFC6C01`).

### Verified Firmware Profiles (`BCM_PROFILES`)

| Profile | Part Number Prefixes | SW Version | XCP TX / RX | `gfa_aes_buf` | `ika_working` | `ffb_nvm_key` (`NvM 0x02`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`ea_0511`** | `5Q0937084EA`, `5Q0937086BH`, `5Q0937085C` | `0511` | `0x1BFC7600/01` | `0x40013232` | `0x4000029B` | `0x40005D24` |
| **`dg_0312`** | `5Q0937084DG`, `5Q0937084DH` | `0312` | `0x1BFC7600/01` | `0x400131E2` | `0x4000029B` | `0x40005CC6` |
| **`dd_0273`** | `5Q0937084DD`, `5Q0937084CG`, `5Q0937085B` | `0273` | `0x1BFC6C00/01` | `0x4000F856` | `0x40000297` | `0x40004356` |
| **`bq_0212`** | `5Q0937084BQ`, `5Q0937084BC` | `0212` | `0x1BFC7600/01` | `0x4000D782` | `0x40000247` | `0x40003EE8` |
| **`bl_0175`** | `5Q0937084BL`, `CJ`, `AN`, `AL` | `0173`, `0175` | `0x1BFC7600/01` | `0x40006402` | `0x4000E180` | `0x40007BE8` |
| **`ac_0137`** | `5Q0937085AC`, `BD`, `F`, `J`, `M`, `Q` | `0137` | `0x1BFC7600/01` | `0x40006DFE` | `0x4000E4E8` | `0x400084E8` |
| **`s_0112`** | `5Q0937084S`, `N`, `J`, `E` | `0112` | `0x1BFC7600/01` | `0x40006586` | `0x4000C47C` | `0x400078AE` |

---

## 2. Reading Status, `NvM` Slots & CP Keys (`GFA`, `IKA`, `K_ffb`)

### Diagnostic Status & FFB `NvM` Slots (`can_bcm_status`, `can_bcm_read_all`)

1. **UDS Passport & Status (`0x70E / 0x778`):** reads passport DIDs (`F187`, `F189`, `F191`, `F1A3`, `F17C`, `F197`, `F19E`, `F190`, `0600`) and status DIDs (`BCM_STATUS_DIDS`):
   - `0x03DE` — Component Protection mismatch counter (`cp_mismatch_counter`, 2 B; non-zero -> `cp_active_fault`);
   - `0x0440` — Virgin IKA status (byte 6 bit 0);
   - `0x043F`, `0x02E0`, `0x02F9` — KS status flags and challenge;
   - `0x0A65` — RF frequency `((byte[0] >> 1) & 3)`: `0x00` No RF, `0x01` 315 MHz, `0x02` 433.92 MHz, `0x03` 434.42 MHz;
   - `0x1983`, `0x24A6` — learned FFB remote status.
2. **Reading FFB NvM slots:** in Development Session `10 4F` via `23 12 <nvm_id> 00 00` (or directly from the RAM mirror over XCP in `_read_ffb_slots_via_xcp`):
   - `NvM 0x02` — 16-byte decrypted `K_ffb`;
   - `NvM 0x13..0x19` — 7 × 4-byte FFB Serial IDs (`BE`, also formatted as `LE`);
   - `NvM 0x05..0x0B` — 7 × 4-byte rolling counters;
   - `NvM 0x0C..0x12` — 7 × 1-byte sync statuses (`0 = OK`, `2 = desync`);
   - `NvM 0x03` — learned/synced slot masks.

### How `GFA` and `IKA` Extraction Works (`can_bcm_read_gfa`, `can_bcm_read_keys`)

1. **Mandatory pre-read FFB backup & automatic restore (`_backup_bcm_ffb_for_read` / `_restore_bcm_ffb_after_read`):**
   - *Why:* BCM firmware unconditionally overwrites `NvM 0x02` (`K_ffb`) and clears all learned FFB slots (`NvM 0x05..0x19`) in DFLASH whenever `WFS 80 01` runs.
   - Before sending `80 01`, ContiTool reads the current `K_ffb` and every populated FFB slot (`10 4F` or XCP), writes **`bcm_ffb_backup.json`** to disk, and after key extraction **automatically restores** `K_ffb` and all learned remote keys via standard `80 01 + 80 02` using the recovered `GFA`.
2. **Reading working `GFA`:** once `WFS 80 01` populates the AES key schedule buffer, ContiTool reads the 16-byte `gfa_aes_buf` via XCP and converts MPC5607B halfword byte-ordering to standard FIPS-197 order (`bcm_gfa_raw_to_working()` swaps bytes within each 16-bit halfword).
3. **Recovering `IKA` via BCM `Crypto Job 3` (`_read_bcm_job3_target_in_session`):**
   - `ika_working_addr` is not directly readable via plain XCP, but is accessible to the BCM's internal crypto scheduler (`Crypto Job 3`).
   - ContiTool snapshots RAM from `wfs_rx_buf` to `job3_state_addr` and sends two WFS Ch 3 buffers built by `bcm_build_job3_injection_stages()`:
     - **Stage 1:** arms `job3_state = 3` with cleared `queue_slots`;
     - **Stage 2:** stages a `queue[0]` descriptor `(job_id=3, op=1, priority=0, rounds=10, src_addr=ika_working_addr)` and triggers execution with `WFS 80 01`.
   - Once `job3_state[0] == 1`, ContiTool reads the 16-byte round-9 state (`job3_state[1..16]`) and `last_round_key_addr` via XCP.
   - `bcm_recover_ika_from_job3()` computes the final AES-128 round (`bcm_aes128_final_round()`) and recovers the working 16-byte `IKA` via `AES-128-ECB(GFA_working, final_block)`.

---

## 3. Writing CP Keys (`2E 00BE` / `2E 00BD`) & Adapting FFB Remotes (`80 01` / `80 02`)

### Writing `IKA` and `GFA` Over Standard UDS (`can_bcm_write_keys`)

1. **34-byte key container (`bcm_build_cp_key_container()`):**
   $$\text{Container}_{34\text{B}} = \text{rev8swap}\!\left(E_{\text{current\_IKA}}(\text{new\_key})\right) \;\|\; \text{rev8swap}\!\left(E_{\text{current\_IKA}}(\neg\text{new\_key})\right) \;\|\; \text{key\_type} \;\|\; \mathtt{0x00}$$
   with `key_type = 0x01` for `2E 00BE` (`IKA`) and `0x02` for `2E 00BD` (`GFA`); `bcm_reverse8_swap()` applies the 16-byte half-reversal/swap expected by MPC5607B firmware.
2. **Strict write order (firmware invariant):**
   - Writing `DID 0x00BE` (`new_ika`) automatically wipes stored `GFA` to `16 × 0xFF` and immediately makes `new_ika` the active key.
   - Therefore `2E 00BE` always runs **first** (encrypted under `current_ika` after a `22 02F9` challenge), and `2E 00BD` runs **second** (encrypted under the updated `active_ika`).
3. **Partial-commit protection:** if `2E 00BE` succeeds and `2E 00BD` fails, ContiTool writes a `write_keys_partial` report (`bcm_report.txt/json`) containing `active_ika_hex` and instructs the operator to retry `GFA` using the new `IKA`.

### Adapting FFB Remote Keys (`can_bcm_adapt_ffb`, `can_bcm_adapt_ffb_from_cluster`)

1. **`K_ffb` derivation:** $K_{\text{ffb}} = \text{AES-128-ECB}(K_c, C_{16})$, using immobilizer master key $K_c$ from a `17 FPK_E / Kombi` cluster dump (`bcm_extract_cluster_ffb_material()`) and $C_{16} = \text{FPKE\_FFB\_C16}$.
2. **`WFS Ch 3` PDUs (`0x17F8140E -> 0x17FA0E14`):**
   - **`80 01`** (18 B): `80 01 || AES-128-ECB(GFA_working, K_ffb)` (`bcm_build_wfs_80_01()`).
   - **`80 02`**: each slot `1..N` (renumbered sequentially `1..N` with no gaps, preventing `NRC 0x31`) carries header `((N << 4) | slot)` followed by a 16-byte `AES-128-ECB(K_ffb, ...)` block:
     $$\text{Plain}_{16\text{B}} = \text{Serial}_{\text{LE32}} \;\|\; \text{Counter}_{\text{LE32}} \;\|\; \text{Freq}_1 \;\|\; \text{Flags}_3 \;\|\; \text{CRC32}_{\text{BE32}}(\text{bytes } 0..11)$$
     Clearing all remotes sends `80 02 00`.
3. **Automatic `NRC 0x35 invalidKey` recovery:** if the supplied `GFA` does not match the `GFA` currently inside `09 BCM` (common when CP is active), `can_bcm_adapt_ffb()` reads the BCM's real working `GFA` via XCP and retries `80 01 + 80 02` (`gfa_source="bcm_xcp_fallback"`).

---

## 4. Automatic Session Reports & Privacy Controls

- All BCM workflows (`can_bcm_read_all`, `can_bcm_read_gfa`, `can_bcm_read_keys`, `can_bcm_write_keys`, `can_bcm_adapt_ffb`) atomically write (`_atomic_write_text()` via temp file + `os.replace()`) **`bcm_report.txt`** and **`bcm_report.json`** under `<out_root>/<PN>_<FAZIT>/dumps/<timestamp>_<kind>/` (or `writes/` for writes).
- Local reports contain full unmasked `IKA`, `GFA`, 32-hex `K_ffb`, CP status (`0x03DE`, `0x0440`), and all FFB slots (`KeyID BE/LE`, counters, `Sync`, `Status`), while console/GUI logs remain masked (`_mask_key_hex()`).
- Folder names are sanitized by `_guard_safe_folder_name()` (blocking `..` and Windows reserved names `CON/PRN/AUX/NUL/COM1..9/LPT1..9`), and disk `OSError`s emit warnings without losing extracted keys.
- `report.py` registers `bcm_report.txt`, `bcm_report.json`, `bcm_keys.json`, and `bcm_ffb_backup.json` in `_SECRET_SESSION_FILENAMES`, ensuring they are **never swept** into Problem Report ZIPs when `dumps=None`.

---

## 5. Code Organization

| File | Responsibility |
| :--- | :--- |
| `src/contitool/core/bcm.py` | `BCM_PROFILES`, pure-Python `AES-128`, `bcm_compute_sa_key` (`+0x7A73`), `bcm_recover_ika_from_job3`, `bcm_build_cp_key_container`, `bcm_derive_k_ffb`, `WFS 80 01/80 02` builders/parsers, `bcm_decode_status_dids`, `bcm_extract_cluster_ffb_material`. |
| `src/contitool/can/bcm.py` | `BcmCanLink` (`0x70E/0x778`, `WFS Ch 3`, `XCP`), bridge lifecycle (`_managed_bcm_session`), `can_bcm_status`, `can_bcm_read_all`, `can_bcm_read_gfa`, `can_bcm_read_keys`, `can_bcm_write_keys`, `can_bcm_adapt_ffb`, `can_bcm_adapt_ffb_from_cluster`, and atomic `bcm_report.*` logging. |
| `src/contitool/core/dtc_bcm.py` | ~1,040 bilingual ODIS DTC entries for `09 BCM` (`BV_CentrElectUDS`). |
| `src/contitool/gui/screens/bcm.py` | `BcmScreen`: status overview, CP key read/write (displaying full `K_ffb`), FFB adaptation (including direct import from an open `17` cluster), DTCs. |
| `src/contitool/cli/main.py` | `contitool bcm status | read-gfa | read-keys | write-keys | adapt-ffb` (with `--output-dir`). |
