# 8V0920856 bench investigation

## Scope and safety

- Started: 2026-12-18, approximately 10:06 UTC-03.
- User reports a stable 13.5 V supply and a CANable connected to this Mac by USB.
- Target from the original report: 8V0920856, SW 2700, HW H21,
  EV_DashBoardVDDMQBAB.
- Goal: identify the adapter, verify communication, and diagnose the failed RAM
  read using existing ContiTool diagnostics.
- No flashing, downgrading, RAM/DataFlash writes, coding changes, DTC clearing,
  or unverified firmware modifications.
- Stop on ambiguous adapter identity, unstable communication, or an
  authentication lockout. Do not repeatedly retry failed security access.
- Keep personalized keys and dumps private. Do not commit raw security material.

## Earlier offline findings

- The original operation fails during RAM access used to establish Supplier
  Level 7, before the DataFlash read begins.
- The current source uses a fallback rather than a verified SW 2700 layout.
- The supplied `FL_8V0920856_2800___S.frf` was decoded locally using the existing
  repository algorithm. Its ZIP CRC check passed.
- Its ODX metadata targets 8V0920856 / SW 2800 and lists SW 2700 as an accepted
  starting version. This is not proof that upgrading enables RAM reads.
- Firmware payloads use methods `11` and `AA`; the memory-access implementation
  has not been decoded or decompiled.
- No cluster communication occurred during the earlier offline investigation.

## Step 1 - Inspect this computer and USB enumeration

Actions:

- Checked the worktree with `git --no-pager status --short`.
- Located installed Python runtimes with
  `command -v python3 python3.13 python3.12 python3.14`.
- Inspected USB descriptors with `/usr/sbin/ioreg -p IOUSB -w 0 -l`, selecting
  product/vendor names and vendor/product IDs.
- Reviewed the existing CAN adapter discovery and Kombi CLI read paths.

Results:

- Only `issue/` is untracked; no tracked code changes were present.
- Python 3 and Python 3.13 are available through Homebrew.
- The initial USB snapshot contains hubs, peripherals, and an Ethernet adapter,
  but no identifiable CANable, STM32 serial device, or candleLight adapter.
- A generic file-discovery tool could not enumerate `/dev` because it encountered
  invalid `/dev/fd` entries. A direct serial-device listing will be used instead.
- No serial port or CAN bus has been opened and no CAN frames have been sent.

Next:

- Independently confirm serial-device nodes and macOS USB inventory before
  attempting communication.

## Step 2 - Confirm serial nodes and runtime readiness

Actions:

- Used Python 3.13's `glob` to list `/dev/cu.*` and `/dev/tty.usb*` without
  traversing `/dev/fd`.
- Checked module availability with `importlib.util.find_spec`.
- Queried `/usr/sbin/system_profiler SPUSBDataType -json`.

Results:

- Only Bluetooth, debug-console, and wlan-debug serial nodes are present.
  There is no `/dev/cu.usbmodem*` or `/dev/cu.usbserial*` CANable port.
- Combined with the `ioreg` snapshot, the adapter is not currently identifiable
  by this computer. No ECU-level test can be interpreted until USB enumeration
  succeeds.
- Python 3.13.3 is installed, but `python-can`, `pyserial`, `pyusb`, `gs_usb`,
  PySide6, and pytest are not installed in that interpreter. The checkout's
  `.venv` was also absent in the earlier investigation.
- `system_profiler` supplied no USB device rows. This query is inconclusive;
  the actual device evidence comes from `ioreg` and serial-node enumeration.
- No serial port or CAN bus has been opened and no CAN frames have been sent.

Blocked on:

- Physical USB connection / macOS accessory approval. Request a direct
  reconnection with a known data-capable cable, approval of any macOS accessory
  prompt, and closure of other applications that might own the adapter.
- Adapter firmware identity: SLCAN exposes a serial port; candleLight uses
  `gs_usb` and may not expose one.

## Step 3 - Adapter appears after reconnection

User feedback:

- The CANable had been disconnected and has now been connected.
- Firmware type was not known beforehand.

Actions:

- Repeated USB descriptor and USB serial-node enumeration after this change.
- Tested the required imports with
  `python3.13 -c 'import can, serial; print(can.__version__, serial.__version__)'`.

Results:

- macOS now identifies `CANable2 b158aa7 github_com_nor`, manufacturer
  `Openlight Labs`, VID:PID `16D0:117E`.
- A SLCAN serial channel is present at `/dev/cu.usbmodem3877384E30361`.
  The corresponding `/dev/tty.*` node will not be used.
- The runtime import fails with `ModuleNotFoundError: No module named 'can'`.
- No serial port or CAN bus has been opened and no CAN frames have been sent.

Next:

- Create a repository-local `.venv` using Python 3.13 and install the declared
  runtime requirements. Install pytest for the previously blocked focused
  regression check.
- Check that no other process owns the adapter.
- Verify the target's identification before attempting diagnostic access.

## Step 4 - Restore and validate the local runtime

Commands:

```sh
python3.13 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt pytest
QT_QPA_PLATFORM=offscreen ./.venv/bin/python -m pytest -q tests/test_kombi_issues.py -k 'sw2501_fail_fast_and_accurate_unit_label'
/usr/sbin/lsof -nP /dev/cu.usbmodem3877384E30361 /dev/tty.usbmodem3877384E30361
```

Results:

- Environment creation and dependency installation succeeded.
- Runtime imports confirmed Python 3.13.3, python-can 4.6.1, pyserial 3.5,
  pyusb 1.3.1, PySide6 6.12.1, and pytest 9.2.0.
- The focused existing regression passed: **2 passed, 66 deselected**.
  This validates the source's simulated denial handling, not the real ECU.
- `lsof` produced no owners (exit 1 means no matching open files here).
- An initial direct package-import check lacked `PYTHONPATH=src` and failed to
  locate `contitool`. Repeating with `PYTHONPATH=src` succeeded.
- Repository discovery confirms the CANable's serial channel and SLCAN identity.
- Source version: **2.3.0-rc43**. No changes to application code or verified
  protocol sequences were made.
- No serial port or CAN bus has been opened and no CAN frames have been sent.

## Step 5 - Planned first live test: identification only

- Open only the identified SLCAN channel at the repository-standard 500 kbit/s.
- Use the existing `FpkeCanLink` with `ecu_kind="kombi"` and the standard
  `0x714 -> 0x77E` ISO-TP pair.
- Request extended session `10 03`, then read part number, hardware number,
  software version, hardware version, system name, ODX variant, and ODX version.
- Do not request VIN, FAZIT, security keys, or memory in this first test.
- Save the raw transport trace and a small result file in
  `issue/bench-2026-12-18/`.
- Stop if the link fails or the target is not the reported cluster.

### Step 5 result - Passed

- `10 03 -> 50 03 00 32 00 C8`.
- F187 part number: **8V0920856**.
- F191 hardware number: **8V0920856**.
- F189 software version: **2700**.
- F1A3 hardware version: **H21**.
- F197 system name: **KOMBI**.
- F19E ODX variant: **EV_DashBoardVDDMQBAB**.
- F1A2 ODX version: **009068**.
- `10 01 -> 50 01 00 32 00 C8` returned the ECU to its default session.
- The transport closed normally. No memory or security-access request was sent.
- Evidence: `bench-2026-12-18/01-passport.result.json`,
  `01-passport.can.log`, and `01-passport.can.jsonl`.

Interpretation:

- The USB connection, SLCAN transport, CAN wiring, and diagnostic addressing
  are adequate for a stable identification exchange.
- This does not establish permission to read memory.

## Step 6 - Planned bounded session / memory-access comparison

- Recheck the part number and SW before authentication.
- Compare a one-byte RAM read in extended session and in `10 4F` before SA1.
- Attempt SA1 once with the existing SW 2700 profile's delta. Stop if the
  authentication is rejected or a lockout is reported; no guessed-key retries.
- After a positive authentication response, compare one-byte / 20-byte RAM
  reads at addresses already used by the repository's reader and sanity probes.
- Include one tiny CodeFlash control read to distinguish RAM-only denial from
  wider `0x23` restrictions.
- Keep all tests on the same open transport and record exact negative
  responses and timings.
- No FD11 challenge/proof, NvM staging, `0x3D` write, firmware download, reset,
  or DTC operation is part of this comparison.
- Return to the default session and close the adapter at the end.

### Step 6 result - SA1 accepted; all selected `0x23` reads denied

- Target identity was rechecked: **8V0920856 / SW 2700**.
- Extended-session control returned `50 03 00 32 00 C8`.
- In `10 03`, a one-byte read at `0xFEDD0000` returned **`7F 23 7F`**
  (service not supported in the active session).
- In `10 4F` before SA1, the same read returned **`7F 23 33`**.
- SA1 with the existing profile's delta was accepted: **`27 04 -> 67 04`**.
  No alternate key or second authentication attempt was sent.
- The following reads all returned **`7F 23 33` after successful SA1**:

| Address | Length | Purpose |
| --- | ---: | --- |
| `0xFEDD0000` | 1 byte | Small RAM control read |
| `0xFEDD0000` | 20 bytes | Length comparison |
| `0xFEDC0000` | 1 byte | Lower RAM sanity probe |
| `0xFEDE0000` | 1 byte | Upper RAM sanity probe |
| `0xFEDD5530` | 20 bytes | Original fallback staging-record location |
| `0x00010000` | 1 byte | CodeFlash control read |

- Post-test `3E 00 -> 7E 00` confirmed the ECU remained responsive.
- `10 01 -> 50 01 00 32 00 C8` returned it to the default session.
- Transport closed normally.
- Evidence: `bench-2026-12-18/02-sa1-memory.result.json`,
  `02-sa1-memory.can.log`, and `02-sa1-memory.can.jsonl`.
- Raw security-access traces are local evidence and must remain private.
  The result JSON omits the seed/key and any successfully read memory bytes.

Interpretation:

- This is an actual ECU rejection, not a timeout, bad USB connection, or a
  failed SA1 key calculation.
- Small reads fail as well as the original 20-byte request, so merely shrinking
  the read size does not solve the observed problem.
- Denial occurs at several RAM addresses and at the CodeFlash control address.
  Moving only the fallback staging address is therefore not a supported fix.
- These are bounded observations, not proof that every address or every
  authorization mechanism is inaccessible.
- SA1 acceptance does not imply FD11 Supplier Level 7 access.
- No original FD11 staging/extraction attempt was repeated: it would add failed
  proof/timer side effects without explaining the already demonstrated denial.

## Step 7 - Planned read-only supplier-state check

- Query the existing FD11 status selectors (`01` and `0E`) in session `10 60`
  to observe the current supplier level and penalty timer.
- These are the repository's status queries, not an FD11 challenge or proof.
- Do not clear timers, send dummy proofs, or perform any recovery/reset.
- Stop on a rejected or malformed response, then close the transport.

### Step 7 result - Supplier level 2; FD11 timer active

- Test started at **2026-12-18 13:15:39 UTC** (10:15:39 UTC-03).
- `10 60 -> 50 60 00 32 00 C8`.
- `2E FD 11 01 -> 6E FD 11 02`: reported supplier level is **2**, not 7.
- `2E FD 11 0E -> 6E FD 11 01 EA 5E`: timer is active with **59,998 ticks**.
- At the repository's documented 100 ticks/second, this corresponds to
  approximately **600 seconds**. The live tick rate has not yet been measured.
- `10 01 -> 50 01 00 32 00 C8` returned to the default session.
- No FD11 proof, challenge, staging, timer clearing, or reset was sent.
- Evidence: `bench-2026-12-18/03-fd11-status.result.json`,
  `03-fd11-status.can.log`, and `03-fd11-status.can.jsonl`.

Important qualification:

- The successful-SA1 denial is established, but the active FD11 timer is an
  additional condition to investigate before attributing the whole failure to
  a permanent firmware restriction.
- The original report does not contain these raw supplier-state samples.

## Step 8 - Planned bounded observation of the active timer

- Open one diagnostic session and use the repository's existing bench
  keepalive frames to keep the isolated cluster awake.
- Query only the FD11 timer every two seconds, without challenge/proof or
  timer-reset requests.
- Measure whether the tick count decreases. Stop after 30 seconds if there is
  no observed countdown; do not wait indefinitely on a frozen counter.
- If it counts down, allow up to 750 seconds (the existing source's live
  10-minute-lockout observation limit) for a ready status.
- Only after a ready status, retry the verified SA1 sequence once and compare
  two small RAM reads.
- Keep raw traces and structured results, return to the default session, and
  release the adapter.
- Do not repeat the original key-extraction workflow while the timer is active.

### Step 8 result - Timer cleared naturally; selected SA1 reads still denied

- Observation started at **2026-12-18 13:18:34 UTC** (10:18:34 UTC-03).
- The first status sample reported **59,999 ticks**.
- The counter decreased normally with the existing bench keepalive running.
- Measured average rate: **99.88 ticks/second**.
- After **600.725 seconds**, status became **`6E FD 11 00 00 00`**:
  the FD11 timer reported ready.
- Supplier status still reported **`6E FD 11 02`**, not SL 7.
- The same target identity was checked again.
- Entering `10 4F` and performing SA1 again succeeded: **`27 04 -> 67 04`**.
- The subsequent selected reads still returned **`7F 23 33`**:
  - `0xFEDD0000`, 1 byte;
  - `0xFEDD5530`, 20 bytes.
- The ECU returned to its default session with
  **`50 01 00 32 00 C8`**.
- Observation finished at **2026-12-18 13:28:37 UTC** (10:28:37 UTC-03).
- No challenge, proof, staging, timer-reset, memory-write, flashing, or ECU-reset
  command was sent.
- Evidence: [timer observation and retest results](bench-2026-12-18/04-fd11-timer.result.json),
  plus local `04-fd11-timer.can.log` and `04-fd11-timer.can.jsonl`.

Interpretation and limits:

- Waiting for an observed ready FD11 timer before entering SA1 did not make
  these memory reads work.
- The observations establish a real access denial, not an adapter/USB timeout.
- This is not proof of a permanent restriction or of the exact firmware gate.
  In particular, supplier access remained below SL 7, and the original NvM
  staging / key-extraction sequence was deliberately not repeated.
- Each separately opened `10 60` test initially reported a counter near
  600 seconds. Session transitions may re-arm this condition; the timer state
  after switching to `10 4F` was not independently established.
- There is no evidence here that flashing SW 2800, changing adapters, changing
  RAM offsets, or repeatedly retrying authentication would solve the problem.

## Step 9 - Verify cleanup and preserve evidence

- Confirmed that the CANable's `/dev/cu.*` and `/dev/tty.*` nodes have no open
  process owners after the tests.
- Bench keepalive was stopped and the adapter was released.
- Confirmed that all four live-test result files and corresponding raw traces
  were written to disk.
- The repository's existing `.gitignore` already excludes `*.jsonl`.
  A directory-local ignore rule additionally excludes `*.can.log` so raw
  security-access traces are not accidentally committed.
- Verified both exclusions with `git check-ignore -v`: raw CAN text traces use
  the directory-local rule and JSONL traces use the repository's existing rule.
- Worktree status still showed no tracked application-code changes.
- The final untracked-file listing contains the user's original attachments,
  this investigation document, four result JSONs, and the scoped ignore rule;
  it excludes raw security-access traces.
- The restored `.venv` remains available for future authorized testing.

## Current outcome

| Question | Result |
| --- | --- |
| Can this Mac communicate through the CANable? | Yes; live identification passed. |
| Is it the reported cluster? | Yes; 8V0920856 / SW 2700 / HW H21. |
| Does the existing SA1 calculation authenticate? | Yes; `67 04` observed twice. |
| Do the selected RAM reads work after SA1? | No; exact `7F 23 33` responses. |
| Does waiting for the observed FD11 timer help those reads? | No; the selected retest still failed. |
| Was a complete DataFlash read or FD11 key extraction performed? | No; diagnostic scope was deliberately bounded. |
| Is the exact firmware-specific access requirement known? | Not yet. |

Useful evidence:

- [Identification result](bench-2026-12-18/01-passport.result.json).
- [Session / SA1 / memory comparison](bench-2026-12-18/02-sa1-memory.result.json).
- [Supplier level and initial timer status](bench-2026-12-18/03-fd11-status.result.json).
- [Complete countdown and post-ready retest](bench-2026-12-18/04-fd11-timer.result.json).

Next steps:

- No additional repeated bench probes are recommended at this point.
- Resolve the firmware-specific `0x23` authorization and NvM staging requirements
  before changing the read workflow.
- If an existing personalized backup is available, the tool's documented
  known-key SL 7 path is a separate avenue to evaluate with that backup.
- For offline firmware analysis, an accurately decoded SW 2700 image is more
  directly relevant than the supplied SW 2800 update. Do not flash the update
  merely to experiment or treat it as a personalized backup.

## Further investigation requested at 10:34 UTC-03

The user requested investigation of new approaches. The following tests are
distinct hypotheses, not repetitions of the earlier RAM scan. The no-flashing,
no-memory-write, no-guessed-key, and no-counter-reset limits remain in force.

## Step 10 - Recheck the adapter and investigate firmware-specific prior art

Actions and results:

- Repository discovery still identifies the same CANable SLCAN channel.
- `lsof` still reports no process owning either CANable serial node.
- The matching public report is
  [issue #398](https://github.com/perkthefox/mqb_contitool/issues/398).
- Read the recent discussion in
  [issue #171](https://github.com/perkthefox/mqb_contitool/issues/171), which tracks
  newer Kombi access failures.
- An important
  [contributor correction](https://github.com/perkthefox/mqb_contitool/issues/171#issuecomment-7546970250)
  identifies the newer units in that discussion as **RH850 R7F701402 /
  R7F701407**, not V850E2. This is a clue, not yet a verified identification of
  this physical cluster's MCU.
- The existing Kombi source's fallback layout is V850E2. A wrong MCU-family
  assumption could therefore be part of the unsupported-profile problem.
- Revalidated the supplied FRF's ZIP CRC and inspected the complete ODX
  descriptor metadata locally.
- The ODX references `EV_DashBoardVDDMQBAB_009` and `BV_DashBoardUDS_007013`.
- The FRF declares a **70-byte SA2 program** and `ALFID` value **`0141`**,
  in addition to signed encoded flash blocks.
- `0141` describes the flash job's erase/download addressing conventions;
  it must not be assumed to be the RAM-read address format.
- The repository has a reusable SA2 interpreter for another ECU family, but
  that does not establish that it supports every instruction in this program.
  No SA2 key has been sent to this cluster.
- Firmware methods `11` and `AA` are still encoded payloads, not decoded native
  code. Do not infer instruction addresses from those bytes.

Local evidence:

- [FRF metadata inventory](bench-2026-12-18/05-frf-metadata.result.json).
- `bench-2026-12-18/05-frf-security.result.json` contains the FRF's public
  security declarations; it is not a personalized ECU key dump.

## Step 11 - Planned read-format and address-space comparison

Hypotheses:

1. A shorter UDS address/length format could distinguish an unsupported format
   or ISO-TP segmentation issue from a genuine access gate.
2. The V850E2 physical DataFlash address may be inappropriate for an RH850 unit.
3. Additional standard software/hardware identification DIDs may help establish
   the bootloader and platform without opening the cluster.

Bounded tests:

- Recheck `8V0920856 / SW 2700` in extended session.
- Read only standard boot/application/supplier identification DIDs, excluding
  VIN, FAZIT, and programming fingerprints.
- Authenticate once using the already verified SA1 sequence.
- Compare `0x23` ALFID `14`, `24`, and `44` at the same RAM address with a
  one-byte length. `14` fits into a single ISO-TP CAN frame; `44` does not.
- Use one-byte read-only controls at the existing V850E2 DataFlash base
  `0x02000000`, the existing RH850 DataFlash base `0xFF200000`, CodeFlash base,
  and the repository's non-security logical EEL block-1 alias.
- Record every response, including unsupported-format / unsupported-DID
  errors. Stop on transport failure or authentication rejection.
- No programming session, SA2 key, FD11 proof, memory write, routine execution,
  or firmware download is part of this test.

### Step 11 result - Logical EEL read succeeds; native-memory reads still fail

- Target identity remained **8V0920856 / SW 2700**.
- SA1 authentication was accepted again.
- RAM reads with ALFID `14`, `24`, and `44` all returned **`7F 23 33`**.
  The single-frame `14` request therefore did not avoid the denial.
- Native-memory controls at `0x02000000`, `0xFF200000`, and `0x00000000`
  also returned **`7F 23 33`**.
- **New positive result:** a one-byte read at the logical EEL block-1 alias
  **`0xEF000100` returned `63` with the exact requested data length**.
- Standard DID F192 returned supplier hardware identifier
  **`A2C161615030000_G0506`**.
- F182 returned a placeholder-like application-data identification value;
  F180, F181, F18A, and F193 returned `7F 22 31`.
- `3E 00 -> 7E 00` confirmed liveness, and `10 01` returned to default.
- Evidence: [format and address-space results](bench-2026-12-18/06-read-formats.result.json),
  with local `06-read-formats.can.log` and `06-read-formats.can.jsonl`.

Interpretation:

- Service `0x23` is **not globally disabled**: at least one logical EEL read is
  permitted while native-memory addresses are denied.
- This is an address-space / authorization distinction, not a complete
  DataFlash backup or confirmation that protected records are readable.
- F192 does not itself identify the physical MCU; the RH850 clue remains
  unconfirmed for this exact unit.

## Step 12 - Planned bounded logical-EEL record reads

- Stay on the standard `0x714 -> 0x77E` transport.
- Recheck identity and authenticate with the already verified SA1 sequence.
- Read two-byte record headers at a small set of existing logical EEL aliases.
- Request a whole record only when its observed declared length is sensible
  and within the bounded read size. Do not invent missing records or make a
  synthetic "complete backup" from partial data.
- Include normal identity/coding records and the existing security-record IDs
  to determine which classes are readable.
- If record `0x0063` is genuinely readable, validate its existing FD11 SL 7
  key/CRC record using the repository helper. Do not print key bytes or use
  a guessed key.
- Save any readable raw records as local ignored `.bin` files; report only
  lengths, hashes, access results, and validation status.
- No FD11 challenge/proof, write, reset, or programming session is part of
  this test.

## Step 13 - Offline SA2 interpreter capability check

- The FRF's SA2 program is **70 bytes**;
  SHA-256 `3d5fe28669045483bcb8bd8040ff8897cfd8ddd36b6cf92531e899cfae5de773`.
- Tried the existing `vfbl_sa2_key` interpreter with three synthetic seeds,
  never a live ECU seed.
- All three tests rejected **opcode `0x84`**, at program offsets `0x29` or
  `0x0E`. The current interpreter cannot safely be reused unchanged for this
  FRF program.
- Located the established public
  [bri3d/sa2_seed_key reference](https://github.com/bri3d/sa2_seed_key).
  Its documentation includes `0x84` in a tested example.
- No external interpreter has yet been installed, no live SA2 key has been
  calculated, and no SA2 authentication has been attempted.
- Evidence: [synthetic interpreter results](bench-2026-12-18/07-sa2-interpreter.result.json).

### Step 12 result - Normal records readable; security records denied

- Confirmed **8V0920856 / SW 2700** again; SA1 returned `67 04`.
- Complete logical records were read and their two-byte little-endian length
  headers matched the actual returned payload sizes:

  | EEL record | Observed length | Fallback profile length | Result |
  | --- | ---: | ---: | --- |
  | `0x0001` | 88 | 5 | Complete record readable |
  | `0x0030` | 44 | 43 | Complete record readable |
  | `0x0060` | 16 | 16 | Complete record readable |
  | `0x0063` | Not readable | 126 | `7F 23 33` on two-byte header |
  | `0x0064` | Not readable | 146 | `7F 23 33` on two-byte header |
  | `0x0065` | Not readable | 14 | `7F 23 33` on two-byte header |
  | `0x0067` | Not readable | 39 | `7F 23 33` on two-byte header |
  | `0x0068` | Not readable | 128 | `7F 23 33` on two-byte header |

- Stored the three readable records privately as ignored
  `partial-eel-record-0001.bin`, `partial-eel-record-0030.bin`, and
  `partial-eel-record-0060.bin`. No record contents or keys were printed.
- The FD11 SL 7 record could not be read, so **no key/CRC candidate was
  obtained and no SL 7 authentication proof was attempted**.
- The cluster answered tester-present and returned to default session.
- Evidence: [logical EEL results](bench-2026-12-18/08-logical-eel.result.json),
  plus local `08-logical-eel.can.log` and `08-logical-eel.can.jsonl`.

Interpretation:

- Ordinary logical EEL records are accessible with the verified SA1 sequence;
  the selected security-related records are not.
- **The current fallback EEL layout is demonstrably not exact for this unit.**
  This supports treating the fallback RAM staging addresses cautiously, but
  does not prove the MCU family or by itself explain the authorization denial.
- These three records are a **partial diagnostic capture only**, not a
  complete or restorable DataFlash backup.

### Step 13 continuation - Reference interpreter installed for offline analysis

- Reviewed the reference interpreter and its MIT license before using it.
  Opcode `0x84` performs unsigned 32-bit subtraction with a borrow/carry flag.
- An import check failed with `ModuleNotFoundError`, so installed
  `sa2-seed-key==0.0.1` into the ignored local `.venv`.
- The repository dependency manifests and production interpreter are unchanged.
- Next: validate the published reference vector, subtraction/borrow cases,
  and the actual FRF script with synthetic seeds only.

## Step 14 - Planned read-only layout and authentication-capability queries

- Query the existing layout-information DID `22 FE 30` directly, without
  invoking the discovery wrapper that also tries physical CodeFlash reads.
- Inspect only documented layout fields if the exact expected response shape
  is present. Do not silently replace the production profile.
- A seed-only SA2 capability query may establish whether that security level
  exists in the current diagnostic session; no SA2 key will be sent here.
- Any proposed programming-session authentication test requires an explicit
  user decision first. No erase, download, transfer, or write is authorized
  by this investigation.

### Step 13 result - Reference SA2 validation passed offline

- The published README vector produced its exact expected result:
  **`0x6A37F02E`**.
- Two focused subtraction tests passed:
  unsigned underflow set the borrow flag and took the expected branch;
  subtraction without underflow skipped that branch.
- The actual 70-byte FRF program completed with synthetic seeds `0`,
  `0x12345678`, and `0xFFFFFFFF`.
- Every test terminated at the exact end of the bytecode with no unfinished
  loops, within a two-second execution bound.
- This validates the reference interpreter for these offline cases. It does
  **not** establish that this live ECU accepts that programming key.
- No live ECU seed was used and no SA2 key was sent.
- Evidence: [reference validation results](bench-2026-12-18/10-sa2-reference.result.json).

### Step 14 result - Application does not expose the queried interfaces

- Confirmed target identity and successful SA1 authentication again.
- **`22 FE 30 -> 7F 22 31`**: the current application session did not expose
  the expected layout-information DID.
- **`27 11 -> 7F 27 12`** in `10 4F`: the SA2 seed subfunction was rejected
  as unsupported in that tested context.
- No SA2 key was sent and no programming session was entered.
- Returned to default session.
- Evidence: [layout and seed-only results](bench-2026-12-18/09-layout-and-seed.result.json).

## Step 15 - Decision needed before a programming-session test

- The next distinct hypothesis is whether the factory programming-session
  authentication path provides read access that the application denies.
- Proposed scope: enter programming session once, request the known SA2 seed
  subfunction, and send at most one FRF-derived key **only if** the response
  has the expected shape. Then perform a few bounded read-only controls.
- No guessed keys, erase routines, downloads, transfer-data requests,
  memory writes, protection-counter resets, or firmware update.
- Entering programming may temporarily interrupt the normal display, and
  returning to normal operation may require the user to power-cycle the
  isolated bench cluster. This is a session-change test, not risk-free.
- **Authorized by the user:** "Yes you can. Let me know if you need to reset it."
- Execution plan: identify the target, request `10 02` once from extended
  session, and stop if rejected. If accepted, try the SA2 seed/key exchange
  once and only then the bounded read controls.
- Cleanup will attempt default-session restoration and application
  identification. No ECU-reset command will be sent; any required bench
  power-cycle will be requested from the user.

### Private evidence and cleanup verification

- `git check-ignore` confirmed all three partial `.bin` files and the raw
  Step 12 CAN logs are excluded from Git.
- `lsof` returned no owners for the CANable's `cu` and `tty` serial nodes
  after transport cleanup.
- No production source was changed, and no complete RAM/DataFlash backup
  has been obtained.

### Step 15 result - Programming entry rejected; normal diagnostics restored

- Confirmed **8V0920856 / SW 2700** in extended session.
- Sent **one** programming-session request:
  **`10 02 -> 7F 10 22`** (`conditionsNotCorrect`).
- Stopped immediately. There was no SA2 seed/key exchange in programming,
  no retry, no programming-memory read, and no write/erase/download.
- Returned to default, re-entered extended solely for cleanup verification,
  confirmed the original part number and SW version, received
  `3E 00 -> 7E 00`, and returned to default again.
- **No ECU-reset command was sent and no user power-cycle is requested.**
- Evidence: [bounded programming-session test](bench-2026-12-18/11-programming-session.result.json),
  plus local `11-programming-session.can.log` and
  `11-programming-session.can.jsonl`.

Interpretation:

- This attempt did **not** reach the bootloader authentication test; it cannot
  establish whether the FRF-derived SA2 key or programming read access works.
- A programming-entry prerequisite is unmet, but the specific prerequisite
  is not identified by NRC `0x22` alone.
- Next: inspect existing bench-wake handling and any exact precondition
  definitions available locally. Do not guess a routine, clear faults, or
  repeat programming entry without a justified next test.

## Step 16 - Found existing programming preparation; FRF definition limits

- The bare Step 15 attempt did **not** run a programming-precondition routine
  or maintain the repository's KL15 ignition keepalive. Its NRC `0x22` is
  therefore not evidence that a properly prepared programming path is blocked.
- The existing instrument-cluster `prog_precond` procedure uses exactly
  **`10 03 -> 31 01 02 03`**, then reports any nonzero response-tail
  restrictions:
  [existing procedure](../src/contitool/can/fpke.py#L4723).
- The existing `start_keepalive()` uses known bench NM frames and periodic
  **`0x3C0` KL15-on frames with the existing CRC/counter helper**:
  [existing keepalive](../src/contitool/can/fpke.py#L1617).
  No changed frame bytes or drive simulation are proposed.
- These are existing cluster mechanisms, but their acceptance on this exact
  `8V0920856 / 2700` unit is still a live-test question.
- Reopened the exact supplied FRF locally and confirmed the previous FRF/ODX
  hashes. Its XML contains no embedded `DIAG-SERVICE`, `REQUEST`,
  `POS-RESPONSE`, `NEG-RESPONSE`, or `SINGLE-ECU-JOB` definitions.
- A bounded search of short XML metadata found no MCU-family name or
  programming-precondition definition. Encoded native payloads were not
  interpreted; their contents remain unknown.
- Evidence: [FRF definition-boundary results](bench-2026-12-18/12-frf-protocol-definitions.result.json).

## Step 17 - Proposed prepared test; separate permission requested

- Maintain the existing bench KL15 keepalive unchanged.
- Check `31 01 02 03` once. Stop if unsupported, denied, malformed, or if its
  response reports restrictions.
- Only if it returns a valid clear result, request programming session once,
  then at most one FRF-derived SA2 key and the bounded read controls.
- If a logical record header is valid and its declared size is at most
  500 bytes, an exact full-record read may be useful; raw data remains private.
- No flashing, write/erase/download, guessed keys, modified wake frames,
  fault clearing, or ECU-reset command.
- A new decision is requested because this adds preparation and one further
  programming-entry attempt after the stopped baseline.
- **Authorized by the user:** `true`. The prepared test may now run within
  those limits.

### Step 17 result - Explicit precondition restriction `0x02`

- Confirmed **8V0920856 / SW 2700** again.
- Started the existing KL15/NM bench keepalive unchanged. Its worker was
  running and the link recorded **23 additional transmitted frames** during
  the one-second preparation interval.
- Sent one existing programming-precondition check:
  **`31 01 02 03 -> 71 01 02 03 02`**.
- The exact expected routine-response prefix was present, but its nonzero
  tail **`02` reports a restriction**. The prepared test stopped here.
- **No `10 02`, SA2 seed/key request, or programming read was sent** in this
  prepared test.
- Stopped the keepalive, restored default, verified the original part
  number/SW and tester-present response, and returned to default again.
- **No ECU reset was sent; no user power-cycle is requested.**
- Evidence: [prepared-test results](bench-2026-12-18/13-prepared-programming.result.json),
  plus local `13-prepared-programming.can.log` and
  `13-prepared-programming.can.jsonl`.

Interpretation:

- The factory precondition check provides a more precise blocker than the
  earlier generic NRC `0x22`.
- The meaning of restriction **`0x02` must be established for this cluster's
  diagnostic definition**. Do not label it as an immobilizer, speed, voltage,
  or KL15 failure by borrowing another ECU's mapping.
- Transmitting the existing KL15 messages is observed; this alone does not
  prove that this exact unit accepted them as an ignition-on state.
- SA2 execution on the actual cluster remains untested because both attempts
  stopped before that stage.

## Step 18 - Definition lookup, final verification, and next evidence

- A bounded search of the current Kombi and generic workflow code found no
  cluster-specific decoding of precondition restriction `0x02`.
- The public [VW_Flash reference](https://github.com/bri3d/VW_Flash)
  corroborates use of routine `0x0203` before programming entry, but the
  inspected preparation code does not define this cluster's `0x02` result.
- The exact supplied FRF contains flash data and SA2 metadata, not the full
  diagnostic request/response definitions needed to decode this restriction.
- No MCU photo or full `.odx` / `.pdx` diagnostic dataset is currently present
  in the issue folder.
- A targeted raw-trace check confirmed actual transmitted **`0x3C0` frames
  with advancing counters** in Step 17; acceptance by the cluster as KL15-on
  remains unverified.
- Final `lsof` check confirmed both CANable serial nodes have **no owners**.
- The raw logs for Steps 15 and 17 are ignored by Git. `git status` shows only
  the user-requested issue materials; production source is unchanged.

### Current answers

| Question | Status |
| --- | --- |
| Does CANable / ISO-TP communication work? | Verified, including complete multi-frame EEL records |
| Does the existing SA1 key calculation work? | Verified |
| Can this session read native RAM / flash? | Selected native addresses denied with `7F 23 33` |
| Is all `0x23` access blocked? | No: three ordinary EEL records are readable |
| Is the fallback EEL layout exact? | No: records `0x0001` and `0x0030` differ |
| Are security EEL records readable? | Selected records denied with `7F 23 33` |
| Does live programming SA2 work? | Not reached; entry/preconditions blocked |
| What blocks prepared entry? | Explicit restriction `0x02`; exact meaning unresolved |
| Is the physical MCU confirmed? | Yes: `R7F701407`, subsequently confirmed in Step 21 |
| Is there a complete RAM / DataFlash backup? | No; only three partial diagnostic records |
| Is a reset needed now? | No reset is requested; original diagnostics/default session restored |

### What to test next, and when

1. Obtain the complete diagnostic definition for
   **EV_DashBoardVDDMQBAB / 009068**, including its referenced
   **BV_DashBoardUDS / 007013**, to interpret the exact `0x0203` response
   restriction. Do this **before another programming attempt**.
2. Confirm the physical MCU from its marking/photo before selecting another
   RAM profile. **Switch off bench power before opening the cluster or
   photographing its PCB.** Do not substitute a virtual-cockpit profile just
   because both units might use RH850.
3. Once the specific prerequisite is understood and satisfied, repeat the
   single precondition check with the correct bench setup. Proceed to a
   bounded programming/SA2 read test only after a valid clear result.
4. Do **not** repeat blind RAM scans, change the staging address speculatively,
   or flash SW 2800 merely as a diagnostic experiment. The FRF is not a
   personalized backup, and the protected data has not been captured.

## Step 19 - Paused at the user's request

- User chose **"Pause here with the current results"**.
- No further hardware tests will run without resuming the investigation.
- Last verified state: original application identification and default
  diagnostic session restored; CANable released; keepalive stopped.
- No reset or power-cycle is requested now.
- The partial records and raw traces remain private, and the next required
  evidence/tests are documented above.

## Step 20 - Received ODIS export and PCB photos; resumed static analysis

- User supplied the [ODIS HTML report](hw/Cod_Anp_17_s3_cluster_20261218T113718.html)
  and four PCB photos in the [hardware evidence folder](hw/).
- Also inspected the matching
  [ODIS XML result log](hw/Cod_Anp_17_s3_cluster_20261218T113718.xml).
- HEIC is not directly viewable by the analysis image tool. Used macOS `sips`
  to make session-local JPEG previews, inspected them, and removed only those
  temporary previews afterward. All original inputs are unchanged.
- This resumed **file analysis only**. No CAN commands, reset, memory write,
  coding change, or flashing operation was sent.
- Input sizes/hashes and sanitized findings are recorded in
  [ODIS/PCB results](bench-2026-12-18/14-odis-pcb.result.json).

## Step 21 - Physical MCU positively identified

- [MCU close-up](hw/IMG_2047.heic) clearly shows:
  - **`R7F701407`**
  - OEM marking **`A2C03036600`**
- The [whole-board photo](hw/IMG_2045.heic) corroborates the same marking.
  The adjacent ISSI component is separate from this MCU.
- A public
  [device SDK header](https://github.com/HidetoKimura/rh850_u2a_freertos/blob/b8843707240e2484be0639aaa2d79fdad27dae17/source/drivers/etnb0/r_dev_api.h#L226)
  maps `R_DEV_R7F701407` to **`D1M1H_5M`**. It distinguishes this variant from
  `R7F701402` / `D1L2`.
- This replaces the earlier **unconfirmed MCU** finding. The exact device
  variant is now known; generic family/ISA names are not a substitute for a
  matching firmware layout.
- The current software still selects fallback EEL lengths **5 / 43 / 16**
  for records `0x0001 / 0x0030 / 0x0060`, versus the observed **88 / 44 / 16**.
  It still uses staging `0xFEDD5508` and SL 7 address `0xFEDD5530`.
- These facts do **not** validate replacement RAM offsets, authorize an
  unrelated virtual-cockpit loader, or explain away the access denials.
  No production profile or protocol sequence was changed.

## Step 22 - ODIS report matches the target, but is not a live-state scan

- Identification reports exactly:
  - **`8V0920856`**
  - **SW `2700`, HW `H21`**
  - **EV_DashBoardVDDMQBAB / `009068`**
- Its recorded operations are:
  1. `001 Identification`
  2. `006 Read coding`
  3. `007 Read adaptation`
- There is **no fault-memory operation, live measured-values operation, or
  named programming-precondition result** in this export.
- The companion XML has root `protocol`; it is an ODIS result log, not the
  full ODX diagnostic definitions. No diagnostic request/response definition
  elements were found.
- The GFA/IKA and IMS download/login entries contain no actual exported key
  or login/download data. They show empty/`[not initialized]` representations.
  **This does not prove that the ECU's keys are erased or that it is virgin.**
- Coding includes steering-column locking enabled, and
  `Ignition_activ_e_vehicle`, `DigitalKey`, and `Two_keys` set to `no`.
  These are **configuration fields**, not the live KL15 state, current key
  recognition, or a count of adapted keys.
- Therefore this report cannot yet assign a cluster-specific meaning to the
  precondition restriction **`0x02`**.
- The sanitized findings omit VIN, workstation/account identifiers, raw
  coding, and sensitive byte streams. Keep the original ODIS exports private
  if sharing the investigation externally.

## Step 23 - Remaining useful input and safe next tests

No additional MCU/PCB photos are needed for identification.

The next useful ODIS export is for **control unit 17**, under the same bench
setup used for the precondition test:

1. **Read fault memory**, including DTC status; do not clear it.
2. **Read live measured values** for:
   - terminal 15 / ignition state;
   - terminal 30 / supply voltage;
   - vehicle speed and engine RPM, including missing/invalid signal status;
   - immobilizer / start authorization and current key recognition;
   - steering-column lock / authorization status, if available.
3. If ODIS exposes the **known `0x0203` programming-precondition check** with
   named conditions, capture that result/screen. The raw `02` alone is already
   known; its decoded meaning is what is missing.
4. Note whether a key reader with the cluster's matching key, an ELV, and/or
   a gateway are actually connected on the bench. Coding flags do not prove
   those devices are present.

If a value is unavailable, record it as unavailable rather than substituting
zero or assuming a successful state. Do not execute IMS download/login,
adapt keys, change coding, clear faults, or flash the FRF for this check.

- Hardware testing remains paused pending the relevant state/setup evidence.
- No reset or power-cycle is requested by this static review.

## Step 24 - Clarified the actual source-to-replacement goal

- User explained that the `8V0920856` is a used replacement from another car.
  The goal is to retain the original cluster's vehicle data, back it up, and
  use ContiTool's donor-transfer function to migrate that data into the
  replacement.
- The additional ODIS data requested in Step 23 is unavailable. That
  checklist is **not a prerequisite for continuing this investigation**.
  No further ODIS scan or previous-car matching key is requested for the next
  static comparison.
- Asked only for the original/source cluster's identity and backup status.
  User provided a
  [complete source-backup ZIP](old_cluster_backup/2026-12-18_00-32-43_kombi_read.zip).
- Work remains non-destructive. A transfer goal does not justify a blind
  whole-image write or temporarily wiping the replacement without a
  trustworthy backup and a verified restoration path.

## Step 25 - Traced ContiTool's existing donor-transfer implementation

- The [Kombi transfer core](../src/contitool/core/kombi.py#L2496) and
  [GUI transfer action](../src/contitool/gui/cluster/actions/transfer.py#L141)
  exist. They merge selected identity-data sections into an **actual
  recipient DataFlash working image**.
- This is **not a universal byte-for-byte firmware clone**. The transfer
  intentionally preserves recipient part/software, dataset, coding, and
  FD11 supplier keys. An original-cluster backup does not automatically
  unlock the replacement's FD11 access.
- The [legacy backup workflow](../src/contitool/can/kombi.py#L2251) obtains
  FD11 supplier level 7 before reading protected EEL records. It does not
  enter programming session `10 02` as its direct transfer prerequisite.
  The earlier `0x0203 -> 02` remains an unresolved block on the experimental
  programming alternative, not a reason to keep requesting unavailable
  ODIS measurements before examining the standard transfer path.
- Confirmed locally that `8V0920856 / 2700` still selects the generic
  `0310` profile with staging `0xFEDD5508`, SL 7 address `0xFEDD5530`,
  132 records, and a 9,533-byte logical image.
- Existing offline transfer regression:
  `QT_QPA_PLATFORM=offscreen ./.venv/bin/python -m pytest -q tests/test_kombi.py -k 'dflash_build_analyze_edit_and_transfer'`
  -> **1 passed, 14 deselected**.
  This validates the existing synthetic legacy transfer behavior, **not
  end-to-end support for this replacement hardware**.
- No production code or hardware protocol was changed.

## Step 26 - Verified the original-cluster backup archive

- REA inspected the ZIP as a static archive without executing its contents.
  Inventory Evidence:
  `ev_98a86da092fe754badfb755db8b124b9a8b41cdd07c28040ea6e7269cf238e99`.
- ZIP SHA-256:
  `7836df410f3dc9699179c562dbd7db1bd3ae2595cad6752034e01f7cd2c559fa`.
  All ZIP member CRC checks passed.
- There are **11 ZIP members: 10 files and one directory**. REA's 12-node
  graph also includes the archive itself. The persisted-results validator
  caught and corrected that counting distinction.
- The original/source cluster is **`8V0920873L`, SW `0311`**,
  `EV_DashBoardVDDMQBAB`.
- There are **two snapshots**, not duplicate exact member paths:
  - ZIP root: report timestamp `2026-12-18T03:30:28.585863+00:00`.
  - Full session folder: report timestamp
    `2026-12-18T03:35:13.695629+00:00`.
- Both snapshots contain:
  - `Dflash.bin`: **65,536 B**.
  - `EelLogical.bin`: **9,533 B**, **132 records**.
  - A report matching the actual DataFlash/logical SHA-256 values.
  - Recorded supplier level **7**, personalized immobilizer data, and no
    missing secret records according to the repository parser.
- For both snapshots, logical EEL normalization exactly reproduces the
  64-KiB container. FD11 level-6/7 key CRCs, access CRC, and all four checked
  EEL CRC-16 values pass.
- The full session folder additionally contains **3,145,728 B CodeFlash**
  matching its report, plus an Immo passport matching the parsed binary.
- The snapshots differ at EEL IDs
  `0x0024 / 0x0063 / 0x006C / 0x0072 / 0x0074`.
  However, their full Immo passports and FD11 level-6/7, IKA, and GFA keys
  are identical. The only changed component-protection passport field is
  `prng_0`.
- Use the **later full session folder as the analysis reference**. Both
  snapshots remain intact; they were not merged or edited.
- Both historical reports state `flash_writes=false`. This review did not
  perform a fresh source hardware readback or restoration test.
- There is no `DflashPhysical.bin`. This is a consistent **ContiTool
  CodeFlash + logical EEL backup**, not a raw physical DataFlash image for
  blindly programming another MCU.
- One local analysis formatter initially treated `crc16_checks` as a list.
  Corrected it to the repository's dictionary schema; the complete checks
  then passed. This was a script error, not a cluster error.
- The raw source ZIP is already tracked by Git and contains vehicle
  credentials and identifiers. **Do not publish it unredacted.** No file
  was removed, untracked, or rewritten; the derived review omits those values.

## Step 27 - Source backup is usable; replacement access/layout is still missing

| Property | Original/source | Used replacement |
| --- | --- | --- |
| Part / SW | `8V0920873L / 0311` | `8V0920856 / 2700` |
| Working DataFlash backup | Verified archive consistency | Not obtained |
| Supplier level observed | 7 in saved read reports | 2 in our bench tests |
| EEL `0x0001` length | 5 B | 88 B |
| EEL `0x0030` length | 43 B | 44 B |
| EEL `0x0060` length | 16 B | 16 B |
| Physical MCU evidence | Not photographed/confirmed | `R7F701407 / D1M1H_5M` |
| Native RAM access | Source read workflow succeeded | Tested reads: `7F 23 33` |

- The source also reports `officially_supported=false`, despite having
  completed a consistent read. Therefore **that flag alone is not the
  diagnosis**. The actual replacement RAM denials and different record
  lengths establish the missing access/layout support.
- The three known replacement records do not establish a complete EEL
  profile. Existing FPK_E tables use a different `0x0001` length as well;
  matching the 44-byte coding length is not justification for swapping in
  a generic FPK_E loader.
- A working source backup is now available. The remaining work is a
  firmware-specific replacement read/access method, its actual EEL layout,
  and a verified write/restore path. Manufacturer identity alone does not
  establish cross-cluster compatibility.
- Do **not** write the original 3-MiB CodeFlash or its 64-KiB synthetic
  DataFlash container wholesale into the replacement. Its MCU variant and
  observed layout differ, and its complete backup is still missing.
- No transfer candidate was fabricated from partial replacement records.
  End-to-end cloning remains **unverified**.
- The full sanitized review is in
  [source-backup and transfer results](bench-2026-12-18/15-donor-transfer-support.result.json).

## Step 28 - Next bounded live test, only when the replacement is bench-ready

- No new source-cluster read or extra ODIS export is needed now.
- Before any more CAN commands, confirm that **the used `8V0920856`** is
  again on the isolated, stable-power bench with CANable, not installed in
  the car and not confused with the original cluster.
- Proposed next test: a bounded **read-only EEL header inventory** of
  metadata records, including the previously untested `0x0066` identifier
  header. This can distinguish more of the replacement's layout without
  guessing RAM offsets.
- Use identification, previously verified SA1, and short `0x23` reads only.
  No SL 7 key guesses, `2E FDE3`, memory writes, resets, flashing, coding
  changes, or clearing of faults.
- This inventory would be **partial diagnostic evidence**, not a complete
  backup or proof that cloning is ready.

## Step 29 - Checked public MCU references without guessing a memory map

- Searched public GitHub code for the exact `R7F701407` device marking
  (first 10 results). The useful result was the already identified device
  SDK classification; unrelated third-party pages were not treated as
  memory-map evidence.
- A DuckDuckGo lookup for `R7F701407 D1M1H RAM memory map` stopped at a
  human-verification challenge. No bypass was attempted.
- No authoritative RAM map was obtained in this pass. The SDK variant name
  alone does not justify new RAM offsets or a generic RH850/FPK_E loader.
- The bounded EEL metadata test in Step 28 avoids that assumption. It still
  requires fresh confirmation that the replacement is on the isolated bench.

## Step 30 - Ran the approved 13-header inventory on the replacement

- User confirmed the replacement was on the isolated, stable **13.5 V**
  bench, with CANable connected to this Mac, and approved the bounded test.
- CANable was present and neither serial node had an open owner before
  connecting. Verified **`8V0920856 / 2700`** before any authentication.
- Entered `10 03`, then `10 4F`. One SA1 key exchange using the previously
  verified `+0xB80B` algorithm was accepted. No guessed or SL 7 keys were sent.
- Sent exactly **13** two-byte `23 44` EEL header requests:

| EEL ID | Replacement header result |
| --- | --- |
| `0x0001` | 88 B |
| `0x0002` | 132 B |
| `0x0003` | 252 B |
| `0x0030` | 44 B |
| `0x0038` | 68 B |
| `0x003E` | 196 B |
| `0x0043` | 16 B |
| `0x0045` | 96 B |
| `0x0046` | 136 B |
| `0x0060` | 16 B |
| `0x0061` | 132 B |
| `0x0062` | 132 B |
| `0x0066` | `7F 23 33` |

- **12 headers readable; one denied.** Even the header at the legacy
  FD11-identifier location `0x0066` remains denied after accepted SA1.
- The test took **2.495 seconds**. Restored default session with `10 01`;
  identification afterward remained **`8V0920856 / 2700`**.
- Closed the link. A subsequent ownership check found no open owner on
  either serial node. No keepalive or other CAN process was left running.
- Decoded the private raw TX trace to verify the actual requests, rather
  than relying only on the script's declared scope:
  - `0x10`: **3** requests (`03`, `4F`, `01`).
  - `0x22`: **4** identification requests.
  - `0x23`: **13**, each exactly the intended address and two-byte size.
  - `0x27`: **2** requests (the verified SA1 exchange).
  - All transmitted frames used **`0x714`**. No `0x11`, `0x2E`, `0x3D`,
    download/flash, or generic FPK_E loader command was transmitted.
- No new native RAM probe, memory-write command, reset, fault clear,
  programming session, or timer-reset operation was performed.
- [Header inventory results](bench-2026-12-18/16-target-eel-headers.result.json)
  contain the sanitized outcomes. Matching raw traces remain ignored/private.

## Step 31 - No bundled reference layout matches all observed headers

Compared the 12 readable replacement headers with the actual original backup
and the bundled reference tables:

| Reference | Exact lengths matching the replacement |
| --- | --- |
| Actual `8V0920873L / 0311` source backup | 5 / 12 |
| Kombi `0310` | 5 / 12 |
| Kombi `2210` | 3 / 12 |
| Kombi `2220` | 4 / 12 |
| FPK_E `83A` | 9 / 12 |
| FPK_E `1703` | 9 / 12 |
| FPK_E `4192` | 9 / 12 |

- The replacement is **closer to the FPK_E record layouts than to the
  selected legacy Kombi layout**, but no reference matches all 12.
- The FPK_E mismatches are `0x0001`, `0x0038`, and `0x003E`.
  This is partial format evidence, **not proof of FPK_E loader/CPU/access
  compatibility**.
- No existing table, RAM offset, checksum, loader, or backend was changed
  based on these partial matches.
- [Layout comparison and raw-trace validation](bench-2026-12-18/17-eel-layout-comparison.result.json)
  records the exact comparisons and scope checks.

## Step 32 - Current cloning status and what must happen before writing

- **Original/source backup:** consistent, personalized, and available.
  No additional original-cluster read or ODIS scan is needed now.
- **Replacement transport/basic access:** CAN, ISO-TP, identification, SA1,
  and ordinary EEL reads work. This is not a blanket inability to communicate
  with the replacement.
- **Replacement protected access:** still unresolved. The earlier RAM
  denials and the current `0x0066` header denial prevent a trustworthy complete
  replacement backup through the current route.
- **Replacement format:** differs from the source and has no exact bundled
  reference profile. A blind copy of the original firmware/DataFlash is not
  an implementation of safe donor transfer for this MCU.
- To finish the requested transfer, ContiTool needs a verified
  **`R7F701407 / SW 2700` access/read path**, its complete record layout,
  format-aware migration preserving replacement hardware-specific data, and
  a verified write/restoration procedure.
- No complete replacement backup, transfer candidate, or end-to-end clone
  was produced. **Cloning is not ready yet.**
- No further live test or reset is requested at this point. The default
  session and unchanged identification were verified, and the adapter was
  released. Do not flash the source image or use the FRF as a casual
  troubleshooting experiment while the replacement access/layout is unverified.
