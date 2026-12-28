"""VAS 6154 / VNCI 6154A through the VW D-PDU API (ISO 22900-2) as a python-can bus. Windows only.

Verified with a VNCI 6154A and the 64-bit PDUAPI_VW.dll: a plain raw-CAN link sends but never receives.
What works is two links on the raw-CAN resource of pins 6/14:
  * TX link: CllCreateFlag 80 00 00 00 (RawMode), STARTCOMM with 0 send cycles, then one SENDRECV per frame
    (1 send, 0 receives) whose data is the 4-byte big-endian CAN ID followed by the payload;
  * RX link: CllCreateFlag 80 00 00 01 (RawMode + monitor, as the driver's own CAN trace opens it),
    CP_MonitoredChannels/CP_DataPacketSize/CP_CollectTimeout/CP_Baudrate, then a SENDRECV with 0 sends and -1
    receives. The exported API needs at least one expected response there; an accept-anything one is enough.
    Every bus frame arrives as a result: 4-byte ID + data; RxFlag byte 3 bit 0 = our own frame, byte 2 bit 0 = 29-bit.
Closing follows the driver's own CAN trace (CMonitor2Logfile, 27.2 and 31.0): cancel the monitor primitive, then
disconnect and destroy; the send link gets STOPCOMM first, as ODIS does. Without that, drivers 30.x left the VCI with
a stale monitor and every second session died 2 s after the monitor PDUConnect (PDU_ERR_COMM_PC_TO_VCI_FAILED).
Note: PDUModuleConnect lets the VW driver reflash the VCI to its own version (about 30 s), so the driver version is
checked before that: only versions known to work run without an explicit confirmation.
"""

from __future__ import annotations

import atexit
import collections
import contextlib
import ctypes as C
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import can

from contitool.can.transport import positive_prefix
from contitool.i18n import tr
from contitool import session_log as _session_log

U32, S32, U8 = C.c_uint32, C.c_int32, C.c_uint8

RAWCAN_OBD6_14 = 0x30030003  # MDF_VW resource VAS6154_RAWCAN_CAN1_HS_OBD6_14 (VAS6154 and VAS6154A)
COPT_STARTCOMM, COPT_STOPCOMM, COPT_SENDRECV = 0x8001, 0x8002, 0x8004
IT_RESULT, IT_STATUS, IT_ERROR, IT_PARAM = 0x1300, 0x1301, 0x1302, 0x1200
PT_UNUM32 = 0x105
ERR_COMM_PC_TO_VCI_FAILED = 0x11  # the VCI dropped the connection (it restarts its service in ~3 s)
ERR_EVENT_QUEUE_EMPTY = 0x71
ERR_TX_QUEUE_FULL = 0x70
ERR_FCT_FAILED = 0x01  # "the call failed": from PDUModuleConnect it is a module whose own service did not answer
ERR_INVALID_PARAMETERS = 0x50
VW_MODULE_TYPE_ID = 14  # a Volkswagen VCI (VAS 6154 / 6154A); 12 is some other vendor's J2534 driver
VCI_RESTART_WAIT = 4.0
VCI_UPDATE_MIN_WAIT = 5.0  # PDUModuleConnect reflashing the VCI ("UPDATE complete") takes ~15-50 s and ends with 0x01
VCI_BUSY_WAIT = 12.0  # wait for a VW VCI reporting Status='busy' (lock lease / recent close) to become Status='available'
VCI_REFLASH_BUSY_WAIT = 65.0  # genuine VAS6154A holds Status='busy' (SuspendingLockSign lease) ~30-50 s after image-switch reboot
VCI_REFLASH_MAX_ATTEMPTS = 6  # across fresh PDUConstruct refreshes while a genuine VAS6154A completes reboot & ModuleUpdate
# Driver versions (major.minor) that run without asking: 27.2 is verified on hardware (backup, write, UDS flash) and
# ships with ContiTool in dpdu/. On 30.3, 31.0 and 31.1 the VCI stops answering partway through a UDS flash (around
# block 550 of 2,975, every report so far), so those and anything unknown need the user's explicit go-ahead.
SUPPORTED_DRIVERS = ("27.2",)
UNSTABLE_DRIVER_MAJOR = 30  # from this version on: see above
accepted_drivers: set[str] = set()  # other versions the user confirmed in this run
# Programs that hold the VCI while they run (its device lock) and reflash it to their own driver's version:
# ODIS-S / ODIS-E (OffboardDiagLauncher.exe) and VCTool. Matched as part of the process name, lower case.
VCI_PROGRAMS = ("offboarddiag", "vctool")
CLLST_OFFLINE = 0x8050
COPST_DONE = (0x8012, 0x8013)  # FINISHED, CANCELLED
# One frame at a time. Every frame is a primitive the VCI runs about every 4 ms. When its firmware queue overflows
# ("Rx Firmware Cop-Queue full", seen with ~50 queued and also at a depth of only 14 while frames streamed in) the
# driver re-sends that frame later, out of order (0x2f8 went out 107 ms after 0x2f9), which broke the RAM-loader
# payload and the ECU reset. Waiting for each FINISHED keeps the order; it costs ~10 % on a read.
# Raise to 2-4 only after reads at that setting give byte-identical dumps.
MAX_TX_IN_FLIGHT = 1
# A few VNCI 6154A units take 130-200 ms per RawMode TX primitive (#49). With MAX_TX_IN_FLIGHT = 1 that puts a
# >150 ms gap between frames on CAN, triggering the J533 factory RAM-Loader's receive timeout (`03 00 02 00 01`).
# When measured RawMode TX RTT repeatedly exceeds SLOW_TX_RTT_THRESHOLD, pipeline up to SLOW_TX_IN_FLIGHT frames
# (well under the ~14-frame firmware queue limit) and drop straight back to 1 if ERR_TX_QUEUE_FULL is ever seen.
SLOW_TX_RTT_THRESHOLD = 0.05
SLOW_TX_IN_FLIGHT = 4
MODULE_READY = (0x8060, 0x8063)  # MODST_READY, MODST_AVAIL
# Monitor ComParams (id, class, value) exactly as PDUAPI_VW.dll's CMonitor2Logfile sets them, except the collect time:
# 1000 ms suits a log file; 10 ms hands every frame over right away (the gateway answers ~0.6 ms after a request).
MONITOR_PARAMS = ((165, 2, 1), (163, 3, 2300), (164, 1, 10))  # CP_MonitoredChannels=CAN1, CP_DataPacketSize, CP_CollectTimeout
CP_BAUDRATE = 126
# The receive thread polls this fast while frames keep coming, and backs off to the second value when the bus is
# quiet. CP_CollectTimeout above already batches for 10 ms, so a 2 ms idle poll costs nothing in latency.
RX_POLL, RX_IDLE_POLL = 0.0005, 0.002
# Frames waiting to be handed to a caller. A full 500 kbit/s bus is ~4000 frames/s and the largest burst we ever
# read is one 4 KB loader chunk (512 frames), so this only ever matters if nobody reads for seconds — an idle link
# kept open between operations. Same bound as the terminal's own trace.
RX_QUEUE_MAX = 50_000


RX_JOIN_TIMEOUT = 2.0
CLOSE_WAIT = 3.0  # how long close_session waits for a running operation to hand the link back
PDU_ID_UNDEF = 0xFFFFFFFE
# The UDS link exactly as ODIS-E opens it for the gateway. ODIS's MCD kernel (McdKernel_vc142_64.dll, VW-MCD 20.0.0)
# sends every ComParam of the protocol from its ODX data before PDUConnect: the ISO_15765_3_on_ISO_15765_2
# COMPARAM-SPEC (byte-identical in 111 of 136 projects, every MQB one among them), overridden by the UDS protocol
# layer PR_UDSOnCAN (P2/P3, Br/Cs 0, RC21/RC78, functional id 0x700, 15 wait frames) and by the gateway's base variant
# BV_GatewUDS (ids 0x710/0x77A only). Values as the driver takes them (texts resolved through the ODX tables), times
# in microseconds; CP_Baudrate is the bus's own. The byte fields (tester-present message 3E 80, empty expected
# responses) equal the driver's defaults and are left alone. One runtime change of ODIS's flash sequence is taken
# over too: it sets CP_RepeatReqCountApp 0 right before the first `36` (2 again only for `37`), so the VCI never
# repeats a block, a key or the final `11 01` on its own — this link lives only for that programming.
ODIS_UDS_COMPARAMS = (
    ("CP_CanTransmissionTime", 150_000), ("CP_ChangeSpeedCtrl", 0), ("CP_ChangeSpeedRate", 0),
    ("CP_ChangeSpeedResCtrl", 0), ("CP_ChangeSpeedTxDelay", 0), ("CP_CyclicRespTimeout", 0),
    ("CP_EnablePerformanceTest", 0), ("CP_Loopback", 0), ("CP_ModifyTiming", 1), ("CP_P2Max", 200_000),
    ("CP_P2Min", 0), ("CP_P2Star", 5_150_000), ("CP_P3Func", 400_000), ("CP_P3Phys", 400_000),
    ("CP_RC21CompletionTimeout", 60_000_000), ("CP_RC21Handling", 1), ("CP_RC21RequestTime", 200_000),
    ("CP_RC23CompletionTimeout", 0), ("CP_RC23Handling", 0), ("CP_RC23RequestTime", 200_000),
    ("CP_RC78CompletionTimeout", 100_000_000), ("CP_RC78Handling", 1), ("CP_RCByteOffset", 0xFFFFFFFF),
    ("CP_RepeatReqCountApp", 0), ("CP_StartMsgIndEnable", 0), ("CP_SuspendQueueOnError", 0),
    ("CP_SwCan_HighVoltage", 0), ("CP_TesterPresentAddrMode", 1), ("CP_TesterPresentHandling", 1),
    ("CP_TesterPresentReqRsp", 0), ("CP_TesterPresentSendType", 0), ("CP_TesterPresentTime", 2_000_000),
    ("CP_TransmitIndEnable", 0), ("CP_Ar", 1_000_000), ("CP_As", 1_000_000), ("CP_BlockSize", 0),
    ("CP_BlockSizeOverride", 0xFFFF), ("CP_Br", 0), ("CP_Bs", 1_000_000), ("CP_CanDataSizeOffset", 0),
    ("CP_CanFillerByte", 0x55), ("CP_CanFillerByteHandling", 1), ("CP_CanFirstConsecutiveFrameValue", 1),
    ("CP_CanFuncReqExtAddr", 0), ("CP_CanFuncReqFormat", 5), ("CP_CanFuncReqId", 0x700),
    ("CP_CanMaxNumWaitFrames", 15), ("CP_Cr", 1_000_000), ("CP_Cs", 0), ("CP_RepeatReqCountTrans", 0),
    ("CP_SendRemoteFrame", 0), ("CP_RequestAddrMode", 1), ("CP_StMin", 0), ("CP_StMinOverride", 0xFFFFFFFF),
    ("CP_BitSamplePoint", 80), ("CP_ListenOnly", 0), ("CP_SamplesPerBit", 0), ("CP_SyncJumpWidth", 15),
    ("CP_TerminationType", 0), ("CPM_VW_TesterPresentGrouping", 0), ("CP_CANFDTxMaxDataLength", 0),
    ("CP_EscapeSequenceHandling", 0), ("CP_CANFDBaudrate", 0), ("CP_CANFDBitSamplePoint", 80),
    ("CP_CANFDSyncJumpWidth", 15),
)
# Its unique-response table: ODIS numbers the gateway's entry 1; the ids are the base variant's, the rest the spec's.
ODIS_UDS_URID = 1
# ISO 22900-2 CALLBACKFNC(event type, hMod, hCLL, pCllTag, pAPITag) — x64 has one calling convention.
EVENT_CALLBACK = getattr(C, "WINFUNCTYPE", C.CFUNCTYPE)(None, U32, U32, U32, C.c_void_p, C.c_void_p)
# With a callback registered the driver wakes the reader of a link as soon as it queues an event, as it does for
# ODIS; this only bounds a wait should a wakeup ever go missing. A link whose callback stays silent after its first
# primitive (CALLBACK_CONFIRM_WAIT) goes back to polling. The RawMode send link is never put on a callback: ODIS has
# no such link, and a RAM-loader payload needs the pace its verified 0.5 ms poll gives.
CALLBACK_WAIT = 0.02
CALLBACK_CONFIRM_WAIT = 0.25
MONITOR_CANCEL_WAIT = 0.3  # for the VCI to report the cancelled monitor before its link is disconnected
OBJT_PROTOCOL, OBJT_BUSTYPE, OBJT_COMPARAM, OBJT_PINTYPE = 0x8021, 0x8022, 0x8024, 0x8025
# Fallback for adapters whose firmware refuses RawMode: one link per request/response id pair, described the way
# ODIS describes its own (bus + protocol + pins, resource PDU_ID_UNDEF) with the ids set in the URID table.
NONRAW_PAIRS = ((0x710, 0x77A), (0x6F0, 0x6F1))  # diagnostics, then the factory RAM-loader
# Known slave ECU UDS pairs behind J533 (17 Kombi / FPK_E, 09 BCM / J519, 13 ACC Radar / MRRevo14F, 2B ELV / J764,
# 6C rear view camera).
SLAVE_UDS_PAIRS = ((0x714, 0x77E), (0x70E, 0x778), (0x757, 0x7C1), (0x731, 0x79B), (0x769, 0x7D3))
# Non-UDS raw CAN request/response pairs that also need CAN1 priming on primed D-PDU VCIs (e.g. 2B ELV WFS5 0x01B -> 0x01A).
PRIME_RAW_PAIRS = ((0x01B, 0x01A),)
# All 11-bit pairs known to ContiTool, programmed together into a primed VCI's RX allowlist when supported.
PRIME_ALLOWLIST_PAIRS: tuple[tuple[int, int], ...] = (*NONRAW_PAIRS, *SLAVE_UDS_PAIRS, *PRIME_RAW_PAIRS)
# Normal fixed 29-bit addressing format candidate for extended IDs inside a multi-URID priming link.
PRIME_EXT29_FORMAT = 6
# A VCI that needs CAN1 primed filters the raw monitor to the priming link's URID response ids, so CAN1 is primed
# with the full 11-bit allowlist when the driver accepts multi-entry URID tables, or switched per pair otherwise.
PRIME_PAIRS = {tx: (tx, rx) for tx, rx in PRIME_ALLOWLIST_PAIRS}
NONRAW_BUS, NONRAW_PROTOCOL = "ISO_11898_2_DWCAN", "ISO_11898_RAW"
NONRAW_PINS = ((6, "HI"), (14, "LOW"))
NONRAW_VERIFY_WAIT = 2.0  # the gateway answers 10 03 in under a millisecond; this only has to outlast the driver
UDS_PROTOCOLS = ("ISO_15765_3_on_ISO_15765_2", "ISO_14229_3_on_ISO_15765_2", "ISO_OBD_on_ISO_15765_2")
ERR_EVT_RX_TIMEOUT = 0x00000103
ERR_EVT_LOST_COMM_TO_VCI = 0x00000106
ERR_EVT_VCI_HARDWARE_FAULT = 0x00000107
# In #113.log the VNCI's internal TCP service restarted after ~125,000 un-freed RawMode send primitives on one link.
# Recycling the RawMode TX link periodically keeps the VCI's primitive table bounded while the monitor stays up.
MAX_RAW_TX_COPS_BEFORE_RECYCLE = 20_000
RAW_TX_IDLE_RECYCLE_THRESHOLD = 5_000
SILENT_RAW_RETRY_COOLDOWN = 8.0


class RawModeUnavailable(can.CanInitializationError):
    """This adapter will not give a RawMode link. Only this refusal may start the fixed-id fallback — a VCI that
    merely dropped the connection must keep its own retry instead."""


class FrameError(can.CanOperationError):
    """A result we refuse to interpret. The read is retried (`read_memory_area` does); the link itself is fine."""


class DPduTransferError(can.CanOperationError):
    """The driver cannot confirm delivery. Do not send another copy on a different link."""

    delivery_uncertain = True


@dataclass(slots=True)
class _UdsResponse:
    data: bytes | None = None
    pending: bool = False
    delivery_uncertain: bool = False  # survives receive-only primitives following NRC 0x78

    def observe(self, event: EventItem, hcop: int) -> bytes:
        """A non-echo result still rules out replay when it races an error or cancellation."""
        if event.ItemType != IT_RESULT or event.hCop != hcop or not event.pData:
            return b""
        result = C.cast(event.pData, C.POINTER(ResultData)).contents
        flags = result.RxFlag
        if not result.NumDataBytes or (flags.NumFlagBytes >= 4 and flags.pFlagData[3] & 0x01):
            return b""
        self.delivery_uncertain = True
        return bytes(result.pDataBytes[: min(result.NumDataBytes, 4128)])


def _is_x64_dll(path: Path) -> bool:
    """PE machine type: the VW package ships both builds, and only a 64-bit one loads into our process."""
    try:
        with path.open("rb") as fh:
            if fh.read(2) != b"MZ":
                return False
            fh.seek(0x3C)
            fh.seek(int.from_bytes(fh.read(4), "little"))
            if fh.read(4) != b"PE\0\0":
                return False
            return int.from_bytes(fh.read(2), "little") in (0x8664, 0xAA64)  # IMAGE_FILE_MACHINE_AMD64 / ARM64
    except OSError:
        return False


class FlagData(C.Structure):
    _fields_ = [("NumFlagBytes", U32), ("pFlagData", C.POINTER(U8))]


class PinData(C.Structure):
    _fields_ = [("DLCPinNumber", U32), ("DLCPinTypeId", U32)]


class RscData(C.Structure):
    _fields_ = [("BusTypeId", U32), ("ProtocolId", U32), ("NumPinData", U32), ("pDLCPinData", C.POINTER(PinData))]


class RscIdItemData(C.Structure):
    _fields_ = [("hMod", U32), ("NumIds", U32), ("pResourceIdArray", C.POINTER(U32))]


class RscIdItem(C.Structure):
    _fields_ = [("ItemType", U32), ("NumModules", U32), ("pResourceIdDataArray", C.POINTER(RscIdItemData))]


class ModuleData(C.Structure):
    _fields_ = [("ModuleTypeId", U32), ("hMod", U32), ("pVendorModuleName", C.c_char_p),
                ("pVendorAdditionalInfo", C.c_char_p), ("ModuleStatus", U32)]


class ModuleItem(C.Structure):
    _fields_ = [("ItemType", U32), ("NumEntries", U32), ("pModuleData", C.POINTER(ModuleData))]


class ParamItem(C.Structure):
    _fields_ = [("ItemType", U32), ("ComParamId", U32), ("ComParamDataType", U32), ("ComParamClass", U32),
                ("pComParamData", C.c_void_p)]


class ExpResp(C.Structure):
    _fields_ = [("ResponseType", U32), ("AcceptanceId", U32), ("NumMaskPatternBytes", U32),
                ("pMaskData", C.POINTER(U8)), ("pPatternData", C.POINTER(U8)), ("NumUniqueRespIds", U32),
                ("pUniqueRespIds", C.POINTER(U32))]


class EcuUniqueRespData(C.Structure):
    _fields_ = [("UniqueRespIdentifier", U32), ("NumParamItems", U32), ("pParams", C.POINTER(ParamItem))]


class UridTable(C.Structure):
    _fields_ = [("ItemType", U32), ("NumEntries", U32), ("pUniqueData", C.POINTER(EcuUniqueRespData))]


class CopCtrl(C.Structure):
    _fields_ = [("Time", U32), ("NumSendCycles", S32), ("NumReceiveCycles", S32), ("TempParamUpdate", U32),
                ("TxFlag", FlagData), ("NumPossibleExpectedResponses", U32),
                ("pExpectedResponseArray", C.POINTER(ExpResp))]


class EventItem(C.Structure):
    _fields_ = [("ItemType", U32), ("hCop", U32), ("pCoPTag", C.c_void_p), ("Timestamp", U32), ("pData", C.c_void_p)]


class ResultData(C.Structure):
    _fields_ = [("RxFlag", FlagData), ("UniqueRespIdentifier", U32), ("AcceptanceId", U32),
                ("TimestampFlags", FlagData), ("TxMsgDoneTimestamp", U32), ("StartMsgTimestamp", U32),
                ("pExtraInfo", C.c_void_p), ("NumDataBytes", U32), ("pDataBytes", C.POINTER(U8))]


class ErrorData(C.Structure):
    _fields_ = [("ErrorCodeId", U32), ("ExtraErrorInfoId", U32)]


def dll_version(path: str) -> str:
    """File version of a DLL ("31.0.0"), or "" if Windows does not report one."""
    try:
        ver = C.windll.version  # type: ignore[attr-defined]
        size = ver.GetFileVersionInfoSizeW(path, None)
        buf = C.create_string_buffer(size)
        info, n = C.c_void_p(), C.c_uint()
        if not size or not ver.GetFileVersionInfoW(path, 0, size, buf) or not ver.VerQueryValueW(buf, "\\", C.byref(info), C.byref(n)):
            return ""
        fixed = C.cast(info, C.POINTER(U32 * 4)).contents  # VS_FIXEDFILEINFO: signature, struc version, MS, LS
        return f"{fixed[2] >> 16}.{fixed[2] & 0xFFFF}.{fixed[3] >> 16}"
    except (AttributeError, OSError):
        return ""


def driver_supported(version: str) -> bool:
    return ".".join(version.split(".")[:2]) in SUPPORTED_DRIVERS or version in accepted_drivers


def driver_unstable(version: str) -> bool:
    """A 30+ driver: the VCI it reflashes to its own version hangs during a UDS flash."""
    major = version.split(".")[0]
    return major.isdigit() and int(major) >= UNSTABLE_DRIVER_MAJOR


def check_driver(version: str) -> None:
    """Refuse a driver version nobody confirmed before PDUModuleConnect gets the chance to reflash the VCI."""
    if driver_supported(version):
        return
    shown = version or "?"
    if driver_unstable(version):
        raise can.CanInitializationError(tr("can.dpdu.work_d_pdu_drivers_30_newer_yours", shown=shown))
    raise can.CanInitializationError(tr(
        "can.dpdu.d_pdu_driver_shown_not_verified_contitool",
        shown=shown,
        items=', '.join(SUPPORTED_DRIVERS),
    ))


def vci_programs_running() -> list[str]:
    """Process names of ODIS / VCTool that are running now (Windows `tasklist`); [] when none, or when it cannot say."""
    if sys.platform != "win32":
        return []
    try:
        # `tasklist` writes in the console OEM codepage (e.g. cp857 on Turkish Windows) while Python's text=True
        # decodes with the ANSI codepage (cp1254); strict decoding kills subprocess's reader thread with
        # UnicodeDecodeError and leaves `.stdout` as None (#47). errors="replace" keeps every ASCII process name.
        out = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            creationflags=0x08000000,  # CREATE_NO_WINDOW: no console flashes up in the GUI
        ).stdout
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return []
    if not out:
        return []
    if isinstance(out, bytes):
        out = out.decode("utf-8", errors="replace")
    names = {line.split('","')[0].strip('"') for line in out.splitlines() if line.strip()}
    return sorted(n for n in names if any(key in n.lower() for key in VCI_PROGRAMS))


def check_vci_free() -> None:
    """ODIS and VCTool must be closed: they hold the VCI, and their driver would reflash it back under us."""
    busy = vci_programs_running()
    if busy:
        raise can.CanInitializationError(tr(
            "can.dpdu.close_odis_vctool_running_items_while_they",
            items=', '.join(busy),
        ))


def bundled_dpdu_dir() -> Path:
    """`dpdu/` next to the ContiTool executable (the repo root when run from source).

    A D-PDU driver folder in there is used as it is, with no installer run and no registry entry. ContiTool ships
    driver 27.2 there (`VW_PDUAPI_27.2`: the DLL, its description files and the VCI image it flashes into the
    adapter); a user's own copy of another version goes next to it. The adapter's USB driver ("VAS6154 add-on",
    HKLM\\Software\\Volkswagen\\VAS6154) is not part of it and has to be installed."""
    root = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[3]
    return root / "dpdu"


def discover_dpdu() -> list[dict[str, str]]:
    """64-bit D-PDU APIs: whatever sits in `dpdu/` next to ContiTool first, then the installed ones from the root
    file named in HKLM\\SOFTWARE\\D-PDU API ("Root File"), ODIS-E's first."""
    if sys.platform != "win32":
        return []
    folder = bundled_dpdu_dir()
    found: list[dict[str, str]] = []
    for dll in sorted(folder.rglob("PDUAPI*.dll")) if folder.is_dir() else []:
        if not _is_x64_dll(dll):
            continue  # the 32-bit build of the same package must not shadow a working 64-bit driver
        name = f"ContiTool · {dll.parent.name}"
        if any(a["name"] == name for a in found):  # several DLLs in one folder still need separate rows
            name = f"{name}/{dll.stem}"
        found.append({"name": name, "dll": str(dll), "version": dll_version(str(dll))})
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\D-PDU API", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            root_file = str(winreg.QueryValueEx(key, "Root File")[0])
        root = ET.parse(root_file).getroot()
    except (OSError, ImportError, ET.ParseError):
        return found
    apis = []
    for node in root.iter("MVCI_PDU_API"):
        lib = node.find("LIBRARY_FILE")
        dll = (lib.get("URI", "") if lib is not None else "").replace("file:///", "").replace("file:/", "")
        dll = dll.replace("%20", " ")
        if dll and Path(dll).exists():
            apis.append({"name": node.findtext("SHORT_NAME", ""), "dll": dll, "version": dll_version(dll)})
    return found + sorted(apis, key=lambda a: not a["name"].upper().endswith("_OE"))


class DPduBus(can.BusABC):
    """Raw CAN on CAN1 (OBD pins 6/14) of a VAS 6154 / VNCI. `channel` picks a D-PDU API by (part of) its name."""

    _contitool_native_trace = True

    def __init__(self, channel: str = "", bitrate: int = 500_000, *, dll: Any = None, module_wait: float = 15.0,
                 **kwargs: Any) -> None:
        self.channel_key, self.bitrate = channel, bitrate  # what open_session matches a kept-open link against
        self.spent = False  # a VCI or link error happened: this link must not be handed to the next operation
        self.claimed = False
        self._closing = False
        self.module_label = self.module_vendor = ""
        self.module_is_vci = False  # a VW VCI, as opposed to another vendor's J2534 driver the VW driver wraps
        self.driver_version = ""  # of the driver DLL in use ("27.2.0"); empty for a DLL handed in
        if dll is None:
            apis = [a for a in discover_dpdu() if not channel or channel.upper() in a["name"].upper()]
            # The driver the user picked wins over one whose name merely contains it (…_OE vs …_OE_2).
            apis = [a for a in apis if a["name"].upper() == channel.upper()] or apis
            if not apis:
                raise RuntimeError(tr("can.dpdu.no_d_pdu_api_vas_6154_vnci"))
            channel = apis[0]["name"]
            check_driver(apis[0]["version"])
            check_vci_free()
            self.driver_version = apis[0]["version"]
            try:
                dll = C.WinDLL(apis[0]["dll"])  # type: ignore[attr-defined]
            except OSError as exc:  # a 32-bit driver gives a bare "[WinError 193] not a valid Win32 application"
                raise can.CanInitializationError(tr(
                    "can.dpdu.d_pdu_driver_did_not_load_dll",
                    dll=apis[0]['dll'],
                    exc=exc,
                )) from exc
        self._dll = dll
        # WinDLL can return different Python wrappers for the same native module.
        self._driver_id = getattr(dll, "_handle", None) or id(dll)
        with _sessions:
            _finish_retired()
            if self._driver_id in _retiring:
                raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
        self._pending: collections.deque[can.Message] = collections.deque(maxlen=RX_QUEUE_MAX)
        # A separate condition lets callers consume a burst while the reader is
        # still draining native events under _rx_lock.
        self._rx_ready = threading.Condition()
        self.rx_queue_drops = self.rx_frame_errors = 0
        # A primitive belongs to one logical link. Two links can have
        # the same hCoP. STOPCOMM has no useful transmission start time.
        self._tx_in_flight: dict[tuple[int, int], float | None] = {}
        self._tx_lock = threading.Lock()
        self._tx_poll_after = 0.0
        self._tx_slow_streak = 0
        self._tx_window = MAX_TX_IN_FLIGHT
        self._tx_cop_count = 0
        self.hmod = self.h_rx = self.h_tx = self._uds_link = 0
        # VW 27.2 assigns hCoP=0 to the first live monitor (#353, #361).
        # Only the API return code indicates whether the start succeeded.
        self._mon_cop: int | None = None
        self._uds_ids: tuple[int, int] | None = None
        self.uds_refusal = ""  # why the last uds_session() stayed on RawMode: goes into the flash result
        self._nonraw_verified = False  # the fixed-id fallback answered a 10 03 on this module
        self._raw_rx_verified = False  # RawMode monitor delivered at least one real (non-echo) bus frame
        self._raw_monitor_deaf = False  # RawMode opened (rc=0) on this module, yet its monitor saw 0 bus frames
        # This VCI keeps CAN1 off the bus in RawMode (every frame only echoed) until a protocol link has been started
        # on it once; the raw links are primed with a short ISO_15765 link whenever they are opened afresh.
        self._raw_needs_prime = False
        # CAN1 was started here but the ECU stayed silent (unpowered, or sitting in the RAM-Loader, which does not
        # answer on 0x710): priming is neither proven nor ruled out, so reopened raw links keep getting it.
        self._raw_prime_unproven = False
        self._primed_ids: tuple[int, int] | None = None  # the pair CAN1 was last primed with (single-URID mode)
        self._prime_allowlist: frozenset[int] = frozenset()  # RX ids allowed by the last multi-URID prime
        self._prime_ext29_format: int = PRIME_EXT29_FORMAT
        self._idle_since: float = 0.0
        self._claimed_by: int | None = None
        self._silent_raw_probe_at = 0.0
        # Set by a logging link: the VCI's echoes of our own frames, kept as (time, raw, flags) for its trace.
        self.echo_trace: collections.deque | None = None
        self.uds_only = False  # adapter only works through ODIS's hardware ISO_15765 link (no RawMode / nonraw)
        self._tx_started = False
        self.nonraw: dict[int, int] = {}  # CAN id we send on -> its link, when the adapter refused RawMode
        self._rx_id: dict[int, int] = {}  # link -> the CAN id its results carry (RawMode puts it in the data)
        self._links: list[int] = []  # every logical link opened, for teardown
        self._rx_lock = threading.RLock()
        self._stop = threading.Event()
        self._rx_thread: threading.Thread | None = None
        self._rx_error: BaseException | None = None
        # link -> event its reader sleeps on, and how many callbacks it got; set from the driver's thread (_watch)
        self._wake: dict[int, threading.Event] = {}
        self._cb_seen: dict[int, int] = {}
        self._event_cb = EVENT_CALLBACK(self._on_event)  # kept alive as long as the driver may call it
        # (hCLL, hCoP) -> ctypes objects its PDUStartComPrimitive pointed at, kept until it finishes: ODIS builds them on a
        # stack frame that outlives the primitive, and nothing guarantees this driver copies them all at the call
        self._cop_keep: dict[tuple[int, int], tuple] = {}
        self._vci_updated = False
        self._module_busy = False
        self._trace_tag = f"dpdu:{channel or self.driver_version or 'default'}"
        self._tx_echo_logged = 0
        reflashing = False
        reflash_deadline = 0.0
        max_attempts = 2
        attempt = 0
        while attempt < max_attempts:
            attempt += 1
            self._vci_updated = False
            self._module_busy = False
            self._call("PDUConstruct", None, None)
            try:
                cur_busy_wait = (
                    min(20.0, max(0.0, reflash_deadline - time.monotonic()))
                    if reflashing
                    else VCI_BUSY_WAIT
                )
                self._open(bitrate, module_wait, busy_wait=cur_busy_wait)
                self.spent = False  # a failed first attempt set it; this link is healthy and may be kept
                break
            except can.CanError as exc:
                self._teardown()
                if self._vci_updated:
                    if not reflashing:
                        reflashing = True
                        max_attempts = max(max_attempts, VCI_REFLASH_MAX_ATTEMPTS)
                    else:
                        max_attempts = max(max_attempts, attempt + 2)
                    reflash_deadline = max(reflash_deadline, time.monotonic() + VCI_REFLASH_BUSY_WAIT)
                retryable = (
                    exc.error_code == ERR_COMM_PC_TO_VCI_FAILED
                    or self._vci_updated
                    or (reflashing and exc.error_code == ERR_FCT_FAILED and time.monotonic() < reflash_deadline)
                    or (not reflashing and self._module_busy and exc.error_code == ERR_FCT_FAILED)
                )
                if attempt >= max_attempts or not retryable:
                    raise
                time.sleep(VCI_RESTART_WAIT)  # the session after a dropped or reflashed VCI always connected in the logs
            except Exception:
                self._teardown()
                raise
        self.channel_info = f"D-PDU {channel}"
        super().__init__(channel=channel, **kwargs)
        self._stop.clear()  # a first attempt that failed went through _teardown, which sets it
        self._rx_thread = threading.Thread(target=self._rx_loop, name="dpdu-rx", daemon=True)
        self._rx_thread.start()
        _session_log.record_bus_event(
            "bus_open",
            bus=self._trace_tag,
            extra={
                "bitrate": bitrate,
                "driver": self.driver_version,
                "module": self.describe(),
                "mode": "uds_only" if self.uds_only else ("nonraw" if self.nonraw else "raw"),
            },
        )

    def _open(self, bitrate: int, module_wait: float, *, busy_wait: float = VCI_BUSY_WAIT) -> None:
        """Take the first module that actually gives a raw CAN link.

        Accepting a connection proves nothing: a foreign J2534 driver connects happily and only then refuses the
        raw-CAN resource, which reached users as a bare `PDUCreateComLogicalLink: D-PDU error 0x01`. So the links
        are opened inside the candidate loop and a module counts as the right one only once they are up."""
        tried: list[str] = []
        failure = ERR_FCT_FAILED
        last: BaseException | None = None
        for hmod, name, vendor, is_vw in self._modules(module_wait, busy_wait=busy_wait):
            self.hmod, self.module_label, self.module_vendor, self.module_is_vci = hmod, name, vendor, is_vw
            try:
                t_conn = time.monotonic()
                if self._call("PDUModuleConnect", hmod, also_ok=(ERR_FCT_FAILED,)) != 0:
                    if is_vw and time.monotonic() - t_conn >= VCI_UPDATE_MIN_WAIT:
                        # PDUAPI_VW.dll reflashed the VCI ("VAS6154_ERROR: UPDATE complete") and ends the call with 0x01;
                        # a fresh PDUConstruct/PDUModuleConnect after the VCI restarts connects cleanly (#23).
                        self._vci_updated = True
                    if is_vw and self._module_busy and not self._vci_updated:
                        raise can.CanOperationError(
                            tr("can.dpdu.vci_busy_lock_denied", module=name),
                            error_code=ERR_FCT_FAILED,
                        )
                    raise can.CanOperationError(f"PDUModuleConnect: D-PDU error 0x{ERR_FCT_FAILED:02X}",
                                                error_code=ERR_FCT_FAILED)
                self._open_links(bitrate)
                return
            except can.CanError as exc:
                # Whatever this module answered, the next candidate still gets its turn.
                failure = exc.error_code or failure
                last = exc
                self.spent = False
                tried.append(name)
                self._drop_module()
        if len(tried) == 1 and last is not None:
            raise last  # with one candidate its own reason says more than any summary of it
        raise can.CanInitializationError(
            tr("can.dpdu.no_d_pdu_module_provided_link_ecu", items=', '.join(tried), last=last),
            error_code=failure,  # a VCI that dropped the link (0x11) still gets the one retry __init__ does
        )

    def _open_links(self, bitrate: int, *, verify: bool = True) -> None:
        """RawMode first — the verified path — and the ODIS-style fallback only if the adapter refuses it.

        These links are new, so nothing about them is spent yet: whatever marked the old ones dead must not make
        `send()` refuse the very first frame of the fallback's own check. `verify=False` reopens a fallback this
        module has already proven, without asking an ECU that may be rebooting right now."""
        self.spent = False
        if self.uds_only:
            if not self._probe_uds_only_fallback(verify=False):
                raise can.CanOperationError(tr("can.dpdu.d_pdu_could_not_reopen_uds_iso"))
            return
        if self._raw_monitor_deaf:
            if not self._open_nonraw(bitrate, verify=verify):
                self._close_links()
                if not verify or not self._probe_uds_only_fallback(verify=True):
                    raise can.CanOperationError(tr("can.dpdu.d_pdu_could_not_reopen_fallback_link"))
            self.spent = False
            return
        try:
            self.h_rx = self._open_monitor(bitrate)
            self.h_tx = self._create((0x80, 0, 0, 0))
            self._call("PDUConnect", self.hmod, self.h_tx)
            self._start(self.h_tx, COPT_STARTCOMM, b"", 0, 0)
            self._tx_started = True
            if self._prime_key() in _prime_modules:
                self._raw_needs_prime = True  # proven on this VCI earlier in this process: no silent first request
            if self._raw_needs_prime:
                # Without a check: after `11 01` the ECU may still be booting, and the start alone unlocks CAN1.
                if not self._prime_allowlist_raw() and not self._prime_raw() and not self._prime_raw():
                    # Unprimed links would echo every frame and look healthy: better no link than a mute one.
                    raise can.CanOperationError(tr("can.dpdu.d_pdu_could_not_start_can1_iso"))
            elif self._raw_prime_unproven:
                if not self._prime_allowlist_raw():
                    self._prime_raw()
        except RawModeUnavailable as refused:
            self._close_links()
            if not self._open_nonraw(bitrate, verify=verify):
                self._close_links()
                if not verify or not self._probe_uds_only_fallback(verify=True):
                    raise refused  # the adapter gives neither, so its own refusal is the useful message
            self.spent = False

    def _drop_module(self) -> None:
        """Release everything one candidate opened, so the next one starts clean (the API is left constructed)."""
        self._close_links()
        if self.hmod:
            self._try("PDUModuleDisconnect", self.hmod)
        self.hmod = 0
        self.module_label = self.module_vendor = ""
        self.module_is_vci = False
        self._nonraw_verified = False
        self._raw_rx_verified = False
        self._raw_monitor_deaf = False
        self._raw_needs_prime = False
        self._raw_prime_unproven = False
        self._prime_allowlist = frozenset()
        self._silent_raw_probe_at = 0.0
        self.uds_only = False

    # ------------------------------------------------------------------ fallback for adapters without RawMode
    def _try(self, fn: str, *args: Any) -> int:
        """A call whose failure is an answer, not a fault: it marks nothing spent and raises nothing."""
        try:
            return int(getattr(self._dll, fn)(*args))
        except Exception:  # noqa: BLE001 - a missing export is simply "this driver cannot do it"
            return -1

    def _object_id(self, kind: int, name: str) -> int | None:
        """Ask the driver for an object id by name — the numbers differ between MDFs, so never hardcode them.

        None means this MDF does not know the name. It must not be 0: the VW MDF numbers `ISO_11898_2_DWCAN` and
        the `HI` pin 0, and reading those as "unknown" kept the hardware ISO-TP link from ever being created."""
        out = U32(0)
        return out.value if self._try("PDUGetObjectId", kind, name.encode(), C.byref(out)) == 0 else None

    def _patch_urid(self, hcll: int, want: dict[str, int], urid: int | None = None) -> None:
        """Ids live in the unique-response table: read it, set the named UNUM32 params, write it back.
        `urid` also renumbers the entry, as ODIS does for its own links — only a single one: several entries would
        end up sharing one number."""
        # A param this MDF does not know is left out; one whose id is 0 is not, 0 being a valid ComParam id.
        by_id = {pid: value for name, value in want.items() if (pid := self._object_id(OBJT_COMPARAM, name)) is not None}
        table = C.POINTER(UridTable)()
        if not by_id or self._try("PDUGetUniqueRespIdTable", self.hmod, hcll, C.byref(table)) != 0 or not table:
            return
        t = table.contents
        for e in range(t.NumEntries):
            entry = t.pUniqueData[e]
            if urid is not None and t.NumEntries == 1:
                entry.UniqueRespIdentifier = urid
            for i in range(entry.NumParamItems):
                item = entry.pParams[i]
                if item.ComParamId in by_id and item.ComParamDataType == PT_UNUM32 and item.pComParamData:
                    C.cast(item.pComParamData, C.POINTER(U32)).contents.value = by_id[item.ComParamId]
        self._try("PDUSetUniqueRespIdTable", self.hmod, hcll, table)
        self._try("PDUDestroyItem", table)

    def _set_urid(self, hcll: int, phys: int, resp: int) -> None:
        """A fixed-id link: 11-bit unsegmented requests on `phys`, 11-bit unsegmented responses on `resp`."""
        self._patch_urid(hcll, {
            "CP_CanPhysReqExtAddr": 0, "CP_CanPhysReqFormat": 5, "CP_CanPhysReqId": phys,
            "CP_CanRespUUDTExtAddr": 0, "CP_CanRespUUDTFormat": 5, "CP_CanRespUUDTId": resp,
        })

    def _open_nonraw(self, bitrate: int, *, verify: bool = True) -> bool:
        """One ODIS-style link per id pair, for an adapter whose firmware refuses RawMode.

        None of this is bench-verified, so the links must prove themselves: `_verify_nonraw` sends one `10 03` and
        requires an answer. A wrong guess therefore ends as a clear "this adapter is not supported", never as a
        session that half works. The diagnostic pair is required; without the loader pair everything except
        reading and writing memory still runs."""
        bus, proto = self._object_id(OBJT_BUSTYPE, NONRAW_BUS), self._object_id(OBJT_PROTOCOL, NONRAW_PROTOCOL)
        pin_ids = [self._object_id(OBJT_PINTYPE, t) for _, t in NONRAW_PINS]
        if bus is None or proto is None or any(p is None for p in pin_ids):
            return False
        pins = (PinData * len(NONRAW_PINS))(*(PinData(n, pid) for (n, _), pid in zip(NONRAW_PINS, pin_ids)))
        for phys, resp in NONRAW_PAIRS:
            rsc = RscData(bus, proto, len(pins), C.cast(pins, C.POINTER(PinData)))
            h, flag = U32(0), (U8 * 4)(0, 0, 0, 0)  # no 0x80: this link is exactly what RawMode is not
            if self._try("PDUCreateComLogicalLink", self.hmod, C.byref(rsc), PDU_ID_UNDEF, None, C.byref(h),
                         C.byref(FlagData(4, flag))) != 0 or not h.value:
                continue
            self._links.append(h.value)
            self._set_u32(h.value, CP_BAUDRATE, 5, bitrate)
            self._set_urid(h.value, phys, resp)
            if self._try("PDUConnect", self.hmod, h.value) != 0:
                continue
            tolerated = (ERR_FCT_FAILED, ERR_INVALID_PARAMETERS)  # a refusal here only rules this pair out
            self._start(h.value, COPT_STARTCOMM, b"", 0, 0, also_ok=tolerated)
            if self._start(h.value, COPT_SENDRECV, b"", 0, -1, accept_any=True, also_ok=tolerated)[0] != 0:
                continue
            self.nonraw[phys], self._rx_id[h.value] = h.value, resp
        if NONRAW_PAIRS[0][0] not in self.nonraw:
            return False
        self._tx_started = True
        if not verify:
            return True
        self._nonraw_verified = self._verify_nonraw()
        return self._nonraw_verified

    def _verify_nonraw(self) -> bool:
        """One `10 03` through the fallback. Nothing back means the guess was wrong, and the adapter is refused."""
        self._pending.clear()
        try:
            self.send(can.Message(arbitration_id=NONRAW_PAIRS[0][0], is_extended_id=False,
                                  data=bytes.fromhex("021003AAAAAAAAAA")))
            end = time.monotonic() + NONRAW_VERIFY_WAIT
            while time.monotonic() < end:
                self._drain_rx_links()
                if self._pending:
                    for m in list(self._pending):
                        _session_log.record_can_frame(
                            "rx",
                            getattr(self, "_trace_tag", "dpdu"),
                            int(m.arbitration_id),
                            bool(m.is_extended_id),
                            bytes(m.data),
                        )
                    self._pending.clear()
                    return True
                time.sleep(RX_POLL)
        except can.CanError:
            return False
        return False

    def _close_links(self) -> None:
        """Release the links of one attempt, leaving the module connected for the next."""
        self._stop_links()
        for h in self._links:
            # ODIS's order: disconnect, then take the callback off, then destroy. Before the disconnect the driver
            # refuses the NULL callback (PDU_ERR_CLL_CONNECTED 0x84, #21 06:59:43) and keeps calling the old one.
            self._try("PDUDisconnect", self.hmod, h)
            self._unwatch(h)
            self._destroy_link(h)
        self._links.clear()
        self.h_rx = self.h_tx = self._uds_link = 0
        self._mon_cop = None
        self._uds_ids = None
        self._tx_cop_count = 0
        self._primed_ids = None
        self._prime_allowlist = frozenset()
        self.nonraw.clear()
        self._rx_id.clear()
        self._tx_in_flight.clear()

    # ------------------------------------------------------------------ hardware ISO-TP / UDS link for fast flashing
    def _set_named_u32(self, hcll: int, name: str, value: int, cls: int = 2, *, supported_only: bool = False) -> bool:
        """Set a named UNUM32 ComParam via PDUGetComParam -> PDUSetComParam so MDF class/type always match.

        `supported_only`: a param PDUGetComParam does not hand out is skipped, as ODIS skips it (its kernel asks
        exactly so whether the interface supports it) — instead of being guessed at with class `cls`."""
        pid = self._object_id(OBJT_COMPARAM, name)
        if pid is None:
            return False
        item = C.POINTER(ParamItem)()
        if self._try("PDUGetComParam", self.hmod, hcll, pid, C.byref(item)) == 0 and item:
            try:
                p = item.contents
                if p.ComParamDataType == PT_UNUM32 and p.pComParamData:
                    C.cast(p.pComParamData, C.POINTER(U32)).contents.value = value
                    return self._try("PDUSetComParam", self.hmod, hcll, item) == 0
                return False
            finally:
                self._try("PDUDestroyItem", item)
        if supported_only:
            return False
        v = U32(value)
        raw = ParamItem(IT_PARAM, pid, PT_UNUM32, cls, C.cast(C.pointer(v), C.c_void_p))
        return self._try("PDUSetComParam", self.hmod, hcll, C.byref(raw)) == 0

    def _set_uds_urids(self, hcll: int, entries: tuple[tuple[int, int, int], ...]) -> bool:
        """Write a multi-entry URID table `(phys_id, resp_id, fmt)` onto a UDS link.

        Returns True only when the required ComParams exist and the driver accepted all entries (`rc == 0`)."""
        if not entries:
            return False
        table = C.POINTER(UridTable)()
        if self._try("PDUGetUniqueRespIdTable", self.hmod, hcll, C.byref(table)) != 0 or not table:
            return False
        try:
            t = table.contents
            if t.NumEntries < 1 or not t.pUniqueData:
                return False
            src_entry = t.pUniqueData[0]
            n_params = src_entry.NumParamItems
            required = (
                "CP_CanPhysReqFormat",
                "CP_CanPhysReqId",
                "CP_CanRespUSDTFormat",
                "CP_CanRespUSDTId",
            )
            by_name = {
                n: self._object_id(OBJT_COMPARAM, n)
                for n in (
                    "CP_CanPhysReqExtAddr",
                    "CP_CanRespUSDTExtAddr",
                    "CP_CanRespUUDTExtAddr",
                    "CP_CanRespUUDTFormat",
                    "CP_CanRespUUDTId",
                    *required,
                )
            }
            if any(by_name[n] is None for n in required):
                return False
            keep: list[object] = []
            arr_entries = (EcuUniqueRespData * len(entries))()
            for idx, (phys, resp, fmt_val) in enumerate(entries, start=1):
                params = (ParamItem * n_params)()
                raw_overrides = (
                    ("CP_CanPhysReqExtAddr", 0),
                    ("CP_CanPhysReqFormat", fmt_val),
                    ("CP_CanPhysReqId", phys),
                    ("CP_CanRespUSDTExtAddr", 0),
                    ("CP_CanRespUSDTFormat", fmt_val),
                    ("CP_CanRespUSDTId", resp),
                    ("CP_CanRespUUDTExtAddr", 0),
                    ("CP_CanRespUUDTFormat", 0),
                    ("CP_CanRespUUDTId", 0xFFFFFFFF),
                )
                overrides = {by_name[name]: val for name, val in raw_overrides if by_name[name] is not None}
                for i in range(n_params):
                    sp = src_entry.pParams[i]
                    params[i].ItemType = sp.ItemType
                    params[i].ComParamId = sp.ComParamId
                    params[i].ComParamDataType = sp.ComParamDataType
                    params[i].ComParamClass = sp.ComParamClass
                    if sp.ComParamDataType == PT_UNUM32 and sp.pComParamData:
                        orig_val = C.cast(sp.pComParamData, C.POINTER(U32)).contents.value
                        v = U32(overrides.get(sp.ComParamId, orig_val))
                        keep.append(v)
                        params[i].pComParamData = C.cast(C.pointer(v), C.c_void_p)
                    else:
                        params[i].pComParamData = sp.pComParamData
                keep.append(params)
                arr_entries[idx - 1] = EcuUniqueRespData(idx, n_params, params)
            new_tbl = UridTable(t.ItemType, len(entries), arr_entries)
            return self._try("PDUSetUniqueRespIdTable", self.hmod, hcll, C.byref(new_tbl)) == 0
        finally:
            self._try("PDUDestroyItem", table)

    def _set_uds_urid(self, hcll: int, phys: int, resp: int) -> None:
        """The UDS link's unique-response table as ODIS writes it: entry 1, physical request on `phys` (0x710),
        segmented response on `resp` (0x77A), the rest from the ODX spec — which is also the driver's default."""
        self._patch_urid(hcll, {
            "CP_CanPhysReqExtAddr": 0, "CP_CanPhysReqFormat": 5, "CP_CanPhysReqId": phys,
            "CP_CanRespUSDTExtAddr": 0, "CP_CanRespUSDTFormat": 5, "CP_CanRespUSDTId": resp,
            "CP_CanRespUUDTExtAddr": 0, "CP_CanRespUUDTFormat": 0, "CP_CanRespUUDTId": 0xFFFFFFFF,
        }, urid=ODIS_UDS_URID)

    def _find_resource_id(self, rsc: RscData) -> int:
        """Resolve a module-specific ResourceId via PDUGetResourceIds when PDU_ID_UNDEF is not accepted."""
        items = C.POINTER(RscIdItem)()
        if self._try("PDUGetResourceIds", self.hmod, C.byref(rsc), C.byref(items)) != 0 or not items:
            return 0
        try:
            top = items.contents
            for i in range(top.NumModules):
                mod_entry = top.pResourceIdDataArray[i]
                if mod_entry.hMod == self.hmod and mod_entry.NumIds and mod_entry.pResourceIdArray:
                    return int(mod_entry.pResourceIdArray[0])
            return 0
        finally:
            self._try("PDUDestroyItem", items)

    def _uds_control(self, hcll: int, cop_type: int, timeout: float) -> bool:
        """STARTCOMM / STOPCOMM on the UDS link, then poll its own events until that primitive finishes.
        True if the VCI reported it finished; False if it was refused, cancelled or still running at `timeout`.

        Not `_start` + `_drain`: those treat a refusal or an error event as a dead adapter, while here it only
        means this link variant does not work and the caller moves on."""
        tx = (U8 * 4)(0, 0, 0, 0)
        ctrl = CopCtrl(0, 0, 0, 0, FlagData(4, tx))  # Time 0, as ODIS fills every primitive
        cop = U32(0)
        if self._try("PDUStartComPrimitive", self.hmod, hcll, cop_type, 0, None, C.byref(ctrl), None,
                      C.byref(cop)) != 0:
            return False
        hcop, end = cop.value, time.monotonic() + timeout
        self._cop_keep[hcll, hcop] = (ctrl, tx)
        while time.monotonic() < end:
            item = C.POINTER(EventItem)()
            if self._try("PDUGetEventItem", self.hmod, hcll, C.byref(item)) != 0 or not item:
                self._wait(hcll, 0.001)
                continue
            ev = item.contents
            status = (C.cast(ev.pData, C.POINTER(U32)).contents.value
                      if ev.ItemType == IT_STATUS and ev.pData and ev.hCop == hcop else None)
            self._try("PDUDestroyItem", item)
            if status in COPST_DONE:
                self._cop_keep.pop((hcll, hcop), None)
                return status == COPST_DONE[0]
        return False

    def _destroy_link(self, hcll: int) -> None:
        """Only release unfinished native buffers after the driver has destroyed their link."""
        if self._try("PDUDestroyComLogicalLink", self.hmod, hcll) == 0:
            for key in list(self._cop_keep):
                if key[0] == hcll:
                    del self._cop_keep[key]

    def _close_uds_link(self) -> None:
        hcll = self._uds_link
        if not hcll:
            return
        self._uds_link = 0
        self._uds_ids = None
        try:
            self._uds_control(hcll, COPT_STOPCOMM, 0.5)
        except Exception:  # noqa: BLE001 - closing goes on whatever the VCI says
            pass
        self._try("PDUDisconnect", self.hmod, hcll)
        self._unwatch(hcll)  # after the disconnect, as ODIS does: the driver refuses it on a connected link
        self._destroy_link(hcll)
        if hcll in self._links:
            self._links.remove(hcll)

    def _stop_receiver(self) -> bool:
        """Never invalidate a handle while the reader is still inside the driver."""
        self._stop.set()
        with self._rx_ready:
            self._rx_ready.notify_all()
        self._wake_all()
        reader = self._rx_thread
        if reader is not None:
            reader.join(timeout=RX_JOIN_TIMEOUT)
            if reader.is_alive():
                self.spent = True
                return False
            self._rx_thread = None
        # A caller blocked in recv() can also be inside PDUGetEventItem
        # on the TX link. Once _stop is set no new poll can start.
        if not self._tx_lock.acquire(timeout=RX_JOIN_TIMEOUT):
            self.spent = True
            return False
        self._tx_lock.release()
        return True

    def _pause_raw(self) -> None:
        if not self._stop_receiver():
            raise can.CanOperationError(tr("can.dpdu.receiver_busy"))
        self._close_links()
        self._pending.clear()

    def _resume_raw(self) -> None:
        """Reopen the links `_pause_raw` closed. If that fails the bus has no links and no receive thread, so it is
        marked spent before the error goes up — the kept-open session must never hand it out again."""
        self._rx_error = None
        try:
            try:
                # a reset usually follows the UDS session, so a fallback already proven here is not asked again
                self._open_links(self.bitrate, verify=not self._nonraw_verified)
            except can.CanError as exc:
                if exc.error_code != ERR_COMM_PC_TO_VCI_FAILED:
                    raise
                self._drop_module()
                time.sleep(VCI_RESTART_WAIT)
                self._open(self.bitrate, 15.0)
        except BaseException:
            self.spent = True
            raise
        self.spent = False
        self._stop.clear()
        self._rx_thread = threading.Thread(target=self._rx_loop, name="dpdu-rx", daemon=True)
        self._rx_thread.start()

    def _open_uds_link(self, bus: int, protos: list[int], hi: int, low: int, tx_id: int, rx_id: int,
                       *, verify: bool = True, must_start: bool = False,
                       urid_entries: tuple[tuple[int, int, int], ...] | None = None) -> bool:
        """Open and live-verify (`3E 00`) an ISO 15765-2/3 link so VCI firmware segments 514-byte `0x36` blocks.

        Without `verify` nothing is asked of the ECU; `must_start` then still requires the VCI to report the link's
        STARTCOMM finished (priming depends on that start alone)."""
        pins = (PinData * 2)(PinData(6, hi), PinData(14, low))
        for proto in protos:
            rsc = RscData(bus, proto, 2, C.cast(pins, C.POINTER(PinData)))
            # 0x40 (ChecksumMode, RawMode off) is what ODIS-E creates this very link with on this VCI — see the
            # driver log of its own session (PDUAPI_VW_#42, CllCreateFlag=0x40 0x00 0x00 0x00). The raw links keep
            # their hardware-verified 0x80 / 0x80000001.
            h, flag = U32(0), (U8 * 4)(0x40, 0, 0, 0)
            rc = self._try("PDUCreateComLogicalLink", self.hmod, C.byref(rsc), PDU_ID_UNDEF, None, C.byref(h),
                           C.byref(FlagData(4, flag)))
            if rc != 0 or not h.value:
                rid = self._find_resource_id(rsc)
                if not rid:
                    self.uds_refusal = f"PDUCreateComLogicalLink 0x{rc:X}, no resource id"
                    continue
                rc = self._try("PDUCreateComLogicalLink", self.hmod, None, rid, None, C.byref(h),
                               C.byref(FlagData(4, flag)))
                if rc != 0 or not h.value:
                    self.uds_refusal = f"PDUCreateComLogicalLink by resource id 0x{rc:X}"
                    continue
            hcll = h.value
            self._links.append(hcll)
            self._uds_link = hcll
            self._uds_ids = (tx_id, rx_id)
            if not self._set_named_u32(hcll, "CP_Baudrate", self.bitrate, cls=5):
                v = U32(self.bitrate)
                p = ParamItem(IT_PARAM, CP_BAUDRATE, PT_UNUM32, 5, C.cast(C.pointer(v), C.c_void_p))
                self._try("PDUSetComParam", self.hmod, hcll, C.byref(p))
            # Everything else exactly as ODIS sends it (see ODIS_UDS_COMPARAMS). A param this driver does not know
            # is skipped, as ODIS skips the optional ones its driver lacks. P2/P2* only last until the first `50 xx`:
            # ModifyTiming makes the VCI take the ECU's own (`50 02 00 32 01 F4`), the FBL's `7F xx 78` every
            # ~2.5 s are handled by the VCI (RC78Handling 1, up to 100 s), and request_uds bounds every wait itself.
            for name, value in ODIS_UDS_COMPARAMS:
                self._set_named_u32(hcll, name, value, supported_only=True)
            if urid_entries is not None and len(urid_entries) > 1:
                if not self._set_uds_urids(hcll, urid_entries):
                    self.uds_refusal = f"PDUSetUniqueRespIdTable({len(urid_entries)}) refused"
                    self._close_uds_link()
                    continue
            else:
                self._set_uds_urid(hcll, tx_id, rx_id)
            self._watch(hcll)  # ODIS registers its callback before PDUConnect
            if (rc := self._try("PDUConnect", self.hmod, hcll)) != 0:
                self.uds_refusal = f"PDUConnect 0x{rc:X}"
                self._close_uds_link()
                continue
            started = self._uds_control(hcll, COPT_STARTCOMM, 1.0)
            self._confirm_watch(hcll)
            if must_start and not started:
                self.uds_refusal = "STARTCOMM did not finish"
                self._close_uds_link()
                continue
            if not verify:
                self.uds_refusal = ""
                return True
            try:
                probe = self.request_uds(b"\x3e\x00", timeout=1.5, allow_pending=True)
                if probe and (probe[0] == 0x7E or (len(probe) >= 3 and probe[:2] == b"\x7f\x3e")):
                    self.uds_refusal = ""
                    return True
                self.uds_refusal = f"3E 00 answered {(probe or b'').hex(' ')}"
            except TimeoutError as exc:
                self.uds_refusal = f"3E 00: {exc}"
                self.spent = False
                self._close_uds_link()
                if started:
                    return False
                continue
            except can.CanError as exc:
                self.uds_refusal = f"3E 00: {exc}"
            self.spent = False
            self._close_uds_link()
        return False

    def _probe_uds_only_fallback(self, *, verify: bool = True) -> bool:
        """Open ODIS's hardware `ISO_15765` link as the permanent transport when neither RawMode nor `nonraw` works."""
        bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
        hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
        protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
        if bus is None or hi is None or low is None or not protos:
            return False
        if not self._open_uds_link(bus, protos, hi, low, 0x710, 0x77A, verify=verify):
            return False
        self.uds_only = True
        self.spent = False
        return True

    def _prime_allowlist_entries(self, extra_rx: tuple[tuple[int, bool], ...] = ()) -> tuple[tuple[int, int, int], ...]:
        """Deduplicated `(tx_id, rx_id, fmt)` URID entries covering all known 11-bit pairs plus `extra_rx`."""
        entries: list[tuple[int, int, int]] = [(tx, rx, 5) for tx, rx in PRIME_ALLOWLIST_PAIRS]
        seen_rx: set[int] = {rx for _, rx, _ in entries}
        for cid, is_ext in extra_rx:
            rx = int(cid)
            if rx in seen_rx:
                continue
            seen_rx.add(rx)
            fmt_val = self._prime_ext29_format if (is_ext or rx > 0x7FF) else 5
            entries.append((rx, rx, fmt_val))
        return tuple(entries)

    def _prime_allowlist_raw(self, extra_rx: tuple[tuple[int, bool], ...] = ()) -> bool:
        """Start and close one multi-URID ISO_15765 link programming the VCI's RX allowlist for multiple CAN IDs.

        Verified on VAS6154A (VW_PDUAPI_27.2): a single ~28 ms start accepts >=12 URID entries and passes every
        listed response ID simultaneously without re-priming. Falls back cleanly (returns False) if a driver refuses
        multi-entry URID tables."""
        bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
        hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
        protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
        if bus is None or hi is None or low is None or not protos:
            return False
        entries = self._prime_allowlist_entries(extra_rx)
        try:
            opened = self._open_uds_link(
                bus, protos, hi, low, entries[0][0], entries[0][1],
                verify=False, must_start=True, urid_entries=entries,
            )
        except can.CanError:
            opened = False
        self._close_uds_link()
        self.spent = False
        if opened:
            self._primed_ids = None
            self._prime_allowlist = frozenset(rx for _, rx, _ in entries)
        return opened

    def prime_allowlist(self, extra_rx: tuple[tuple[int, bool], ...] = (), *, restart: bool = False) -> bool:
        """Pause RX, program the multi-URID allowlist on CAN1, and restart RX if it was running (or `restart`)."""
        restart = restart or self._rx_thread is not None
        if not self._stop_receiver():
            return False
        rx_err, rx_spent = self._rx_error, self.spent
        try:
            if rx_spent or self._rx_thread is not None:
                return False
            return self._prime_allowlist_raw(extra_rx)
        finally:
            self._rx_error = rx_err
            if rx_spent:
                self.spent = True
            self._stop.clear()
            if restart and not self.spent and self._rx_thread is None:
                self._rx_thread = threading.Thread(target=self._rx_loop, name="dpdu-rx", daemon=True)
                self._rx_thread.start()

    def _needs_reprime(self) -> bool:
        """True when an active RawMode bus relies on CAN1 priming and must re-apply it after link reset or idle."""
        return (
            not self.spent
            and not self.nonraw
            and not self.uds_only
            and bool(self.h_tx)
            and (self._raw_needs_prime or (self._raw_prime_unproven and not self._raw_rx_verified))
        )

    def _reprime_with(self, prev_allowlist: frozenset[int], prev_pair: tuple[int, int] | None) -> bool:
        """Re-apply the saved multi-URID allowlist (including 29-bit ids) or single-URID pair."""
        if prev_allowlist:
            extra = tuple((cid, cid > 0x7FF) for cid in sorted(prev_allowlist))
            return self.prime_allowlist(extra)
        return self._prime_paused(prev_pair or (0x710, 0x77A))

    def allowlist_covers(self, rx_filter: tuple[tuple[int, bool], ...] | None = None) -> bool:
        """True when a primed VCI has an active multi-URID allowlist covering the gateway, loader, and `rx_filter`."""
        if not self._prime_allowlist or not self.h_tx:
            return False
        if self.spent or self.nonraw or self.uds_only or self.j2534_wrapper:
            return False
        if 0x77A not in self._prime_allowlist or 0x6F1 not in self._prime_allowlist:
            return False
        if not rx_filter:
            return True
        return all(int(cid) in self._prime_allowlist for cid, _ in rx_filter)

    def _prime_raw(self, ids: tuple[int, int] = (0x710, 0x77A)) -> bool:
        """Start and close a hardware ISO_15765 link on CAN1 while the RawMode links stay open.

        Some VCIs keep CAN1 off the bus in RawMode (every frame only comes back as a TX echo) until a protocol link
        has been started on it once. Starting one (~35 ms; the VCI sends a functional `0x700 02 3E 80` as it starts)
        unlocks the channel, and the link's response id (`ids`: request, response) becomes the raw monitor's receive
        filter. The unlock outlasts a recycled TX link while the monitor stays open, but is lost once every raw link
        is closed, so `_open_links` repeats this whenever it opens them afresh. Must run while no receive thread
        drains the links."""
        bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
        hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
        protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
        if bus is None or hi is None or low is None or not protos:
            return False
        try:
            opened = self._open_uds_link(bus, protos, hi, low, ids[0], ids[1], verify=False, must_start=True)
        except can.CanError:
            opened = False
        self._close_uds_link()
        self.spent = False
        if opened:
            self._primed_ids = ids
            self._prime_allowlist = frozenset()
        return opened

    def _prime_paused(self, ids: tuple[int, int] = (0x710, 0x77A), *, restart: bool = False) -> bool:
        """`_prime_raw` while the receive thread may be up: stop it for the prime, and start it again after if it
        was running (or `restart`)."""
        restart = restart or self._rx_thread is not None
        if not self._stop_receiver():
            return False
        rx_err, rx_spent = self._rx_error, self.spent
        try:
            if rx_spent or self._rx_thread is not None:
                return False
            return self._prime_raw(ids)
        finally:
            self._rx_error = rx_err
            if rx_spent:
                self.spent = True
            self._stop.clear()
            if restart and not self.spent and self._rx_thread is None:
                self._rx_thread = threading.Thread(target=self._rx_loop, name="dpdu-rx", daemon=True)
                self._rx_thread.start()

    def _prime_for(self, tx_id: int) -> None:
        """Before a frame to 0x710, 0x6F0, or a known slave UDS ID on a primed VCI: switch CAN1's receive filter to that frame's pair.

        Otherwise answers on 0x6F1 or slave UDS response IDs (0x77E / 0x778 / 0x7C1) are filtered out after the
        0x710/0x77A prime. A switch costs one short ISO_15765 start (~35 ms), only when traffic moves between pairs."""
        want = PRIME_PAIRS.get(tx_id)
        if want is None or want == self._primed_ids:
            return
        if want[1] in self._prime_allowlist:
            return
        if not (self._raw_needs_prime or self._raw_prime_unproven) or self.nonraw or self.uds_only:
            return
        self._check_rx()
        with self._tx_lock:
            if self.h_tx:
                self._drain(self.h_tx)
        if self._prime_paused(want) or self._prime_paused(want):
            return
        self.spent = True  # a monitor filtering out the answers would only look like a silent ECU
        self._check_rx()
        raise can.CanOperationError(tr("can.dpdu.d_pdu_could_not_switch_can1_reception", want=f'{want[1]:03X}'))

    def _prime_key(self) -> tuple[str, str]:
        return self.channel_key, self.module_label

    def _raw_answers_after_prime(self) -> bool:
        """Prime CAN1 (preferring the multi-URID allowlist when supported) and ask `3E 00` on RawMode."""
        if isinstance(self._rx_error, FrameError):
            self._rx_error = None
        if not self._stop_receiver():
            primed = False
        else:
            rx_err, rx_spent = self._rx_error, self.spent
            try:
                if rx_spent or self._rx_thread is not None:
                    primed = False
                else:
                    primed = self._prime_allowlist_raw() or self._prime_raw()
            finally:
                self._rx_error = rx_err
                if rx_spent:
                    self.spent = True
                self._stop.clear()
                if not self.spent and self._rx_thread is None:
                    self._rx_thread = threading.Thread(target=self._rx_loop, name="dpdu-rx", daemon=True)
                    self._rx_thread.start()
        self._raw_prime_unproven = primed
        if not primed:
            return False
        self._pending.clear()
        try:
            self.send(can.Message(arbitration_id=0x710, is_extended_id=False, data=bytes.fromhex("023E00AAAAAAAAAA")))
        except can.CanError:
            return False
        end = time.monotonic() + NONRAW_VERIFY_WAIT
        while time.monotonic() < end:
            snap = list(self._pending)
            if any(m.arbitration_id == 0x77A for m in snap):
                for m in snap:
                    _session_log.record_can_frame(
                        "rx",
                        getattr(self, "_trace_tag", "dpdu"),
                        int(m.arbitration_id),
                        bool(m.is_extended_id),
                        bytes(m.data),
                    )
                self._pending.clear()
                return True
            time.sleep(RX_POLL)
        return False

    def _refresh_last_module(self) -> None:
        global last_module
        if _session is self or last_module:
            last_module = self.describe()

    def fallback_from_silent_raw(self) -> bool:
        """When RawMode opened (`rc=0`) without ever delivering a non-echo CAN frame (seen on some VNCI 6154A units
        with D-PDU 27.2), probe the ODIS fixed-ID (`ISO_11898_RAW`) and hardware ISO-TP (`ISO_15765`) channels.

        If one of them answers live on the bus, switch this session to it permanently; if neither answers (e.g. ECU
        unpowered on a healthy RawMode adapter), restore RawMode transparently and return False."""
        with self._rx_lock:
            if self.h_rx:
                self._drain(self.h_rx)
        if (
            self.spent
            or self.nonraw
            or self.uds_only
            or self._uds_link
            or not self.hmod
            or not self.h_rx
            or self._raw_rx_verified
        ):
            return False
        now = time.monotonic()
        if self._silent_raw_probe_at and now - self._silent_raw_probe_at < SILENT_RAW_RETRY_COOLDOWN:
            return False
        self._silent_raw_probe_at = now
        # The VCI that needs priming finishes every frame at once (it only echoes it). A frame still unfinished now
        # went onto a bus where nothing acknowledges it (ECU unpowered, wiring): starting CAN1 cures nothing there,
        # and the check frame would only wait out the send timeout behind it.
        try:
            with self._tx_lock:
                if self.h_tx:
                    self._drain(self.h_tx)
        except can.CanError:
            pass
        if not self._raw_needs_prime and not self._tx_in_flight and self._raw_answers_after_prime():
            # RawMode itself is fine on this VCI once CAN1 is started: stay on it, memory reads included.
            self._raw_needs_prime = True
            self._raw_prime_unproven = False
            _prime_modules.add(self._prime_key())
            self.spent = False
            self._refresh_last_module()
            _session_log.record_bus_event("bus_mode_change", bus=getattr(self, "_trace_tag", "dpdu"), extra={"mode": "raw_primed"})
            return True
        self._pause_raw()
        try:
            if self._open_nonraw(self.bitrate, verify=True):
                self._raw_monitor_deaf = True
                self._raw_prime_unproven = False
                self.spent = False
                self._rx_error = None
                self._stop.clear()
                self._rx_thread = threading.Thread(target=self._rx_loop, name="dpdu-rx", daemon=True)
                self._rx_thread.start()
                self._refresh_last_module()
                _session_log.record_bus_event("bus_mode_change", bus=getattr(self, "_trace_tag", "dpdu"), extra={"mode": "nonraw"})
                return True
        except can.CanError:
            pass
        self._close_links()
        self.spent = False
        if self._probe_uds_only_fallback(verify=True):
            self._raw_monitor_deaf = True
            self._raw_prime_unproven = False
            self.spent = False
            self._rx_error = None
            self._refresh_last_module()
            _session_log.record_bus_event("bus_mode_change", bus=getattr(self, "_trace_tag", "dpdu"), extra={"mode": "uds_only"})
            return True
        self._close_uds_link()
        self._close_links()
        self.spent = False
        self._resume_raw()
        return False

    @contextlib.contextmanager
    def uds_session(self, tx_id: int = 0x710, rx_id: int = 0x77A) -> Iterator[bool]:
        """Temporarily switch CAN1 from RawMode to hardware ISO 15765-2/3 for bulk UDS transfers (`0x34/0x36/0x37`).

        On a VNCI 6154A each RawMode primitive takes ~5 ms over TCP, turning 2,975 x 74 frames into 27 minutes and
        overflowing the VCI's primitive table at ~125k primitives. Hardware ISO-TP sends one 514-byte primitive per
        block (2,975 total) and handles `30 0F 00` FlowControls locally inside the VCI firmware. If the driver or
        adapter refuses or fails the live `3E 00` probe, RawMode is restored transparently."""
        if self._uds_link:
            if self._uds_ids == (tx_id, rx_id):
                yield True
                return
            if not self.uds_only:
                self.uds_refusal = (
                    f"hardware UDS link already active for 0x{self._uds_ids[0]:03X}/0x{self._uds_ids[1]:03X}"
                    if self._uds_ids
                    else "hardware UDS link already active"
                )
                _session_log.record_bus_event(
                    "uds_session_open",
                    bus=getattr(self, "_trace_tag", "dpdu"),
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
                )
                yield False
                return
            if not self.hmod:
                self.uds_refusal = "no D-PDU module"
                _session_log.record_bus_event(
                    "uds_session_open",
                    bus=getattr(self, "_trace_tag", "dpdu"),
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
                )
                yield False
                return
            bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
            hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
            protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
            missing = [n for n, v in ((NONRAW_BUS, bus), ("pin HI", hi), ("pin LOW", low)) if v is None]
            if missing or not protos:
                self.uds_refusal = "driver lacks " + ", ".join(missing or [" / ".join(UDS_PROTOCOLS)])
                _session_log.record_bus_event(
                    "uds_session_open",
                    bus=getattr(self, "_trace_tag", "dpdu"),
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
                )
                yield False
                return
            prev_ids = self._uds_ids or (0x710, 0x77A)
            self._close_uds_link()
            opened = False
            try:
                opened = self._open_uds_link(bus, protos, hi, low, tx_id, rx_id)
            except Exception as exc:  # noqa: BLE001
                self.uds_refusal = f"{type(exc).__name__}: {exc}"
                self.spent = False
                self._close_uds_link()
                opened = False
            if not opened:
                _session_log.record_bus_event(
                    "uds_session_open",
                    bus=getattr(self, "_trace_tag", "dpdu"),
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
                )
                try:
                    if not self._open_uds_link(bus, protos, hi, low, prev_ids[0], prev_ids[1], verify=False):
                        self.spent = True
                except BaseException:  # noqa: BLE001
                    self.spent = True
                yield False
                return
            _session_log.record_bus_event(
                "uds_session_open",
                bus=getattr(self, "_trace_tag", "dpdu"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": True},
            )
            try:
                yield True
            finally:
                _session_log.record_bus_event(
                    "uds_session_close",
                    bus=getattr(self, "_trace_tag", "dpdu"),
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}"},
                )
                self._close_uds_link()
                try:
                    if not self._open_uds_link(bus, protos, hi, low, prev_ids[0], prev_ids[1], verify=False):
                        self.spent = True
                except BaseException:  # noqa: BLE001
                    self.spent = True
            return
        if not self.hmod:
            self.uds_refusal = "no D-PDU module"
            _session_log.record_bus_event(
                "uds_session_open",
                bus=getattr(self, "_trace_tag", "dpdu"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
            )
            yield False
            return
        bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
        hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
        protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
        missing = [n for n, v in ((NONRAW_BUS, bus), ("pin HI", hi), ("pin LOW", low)) if v is None]
        if missing or not protos:
            self.uds_refusal = "driver lacks " + ", ".join(missing or [" / ".join(UDS_PROTOCOLS)])
            _session_log.record_bus_event(
                "uds_session_open",
                bus=getattr(self, "_trace_tag", "dpdu"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
            )
            yield False
            return
        self._pause_raw()
        opened = False
        try:
            opened = self._open_uds_link(bus, protos, hi, low, tx_id, rx_id)
        except Exception as exc:  # noqa: BLE001
            self.uds_refusal = f"{type(exc).__name__}: {exc}"
            self.spent = False
            self._close_uds_link()
            opened = False
        if not opened:
            # One refusal is not proof the adapter can never do it — a busy or rebooting ECU fails the probe too,
            # and sticking would silently condemn every later flash in this process to the slow RawMode path.
            _session_log.record_bus_event(
                "uds_session_open",
                bus=getattr(self, "_trace_tag", "dpdu"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
            )
            self._resume_raw()
            yield False
            return
        _session_log.record_bus_event(
            "uds_session_open",
            bus=getattr(self, "_trace_tag", "dpdu"),
            extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": True},
        )
        try:
            yield True
        finally:
            _session_log.record_bus_event(
                "uds_session_close",
                bus=getattr(self, "_trace_tag", "dpdu"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}"},
            )
            self.end_uds_session()

    def end_uds_session(self) -> None:
        """Leave the hardware ISO-TP link and bring RawMode back. Idempotent: the caller may already have done it.

        Whatever happens here must not replace the error that brought us here, and must never leave the bus
        looking healthy while it has no links — the kept-open session would hand that out to the next operation."""
        if not self._uds_link or self.uds_only:
            return
        self._close_uds_link()
        try:
            self._resume_raw()
        except BaseException:  # noqa: BLE001 - the flash error, if any, is the one worth reporting
            self.spent = True

    def _drain_uds_leftovers(self, hcll: int, hcop: int | None = None, response: _UdsResponse | None = None) -> None:
        while True:
            item = C.POINTER(EventItem)()
            if self._call("PDUGetEventItem", self.hmod, hcll, C.byref(item)) == ERR_EVENT_QUEUE_EMPTY or not item:
                return
            try:
                ev = item.contents
                if response is not None and hcop is not None:
                    response.observe(ev, hcop)
                if ev.ItemType == IT_ERROR:
                    self._event_error_code(ev)
                if ev.ItemType == IT_STATUS and ev.pData:
                    status = C.cast(ev.pData, C.POINTER(U32)).contents.value
                    if status == CLLST_OFFLINE:
                        self.spent = True
                        raise can.CanOperationError(tr("can.dpdu.vci_closed_d_pdu_link"))
                    if status in COPST_DONE:
                        self._cop_keep.pop((hcll, ev.hCop), None)
            finally:
                self._try("PDUDestroyItem", item)

    def request_uds(self, req: bytes, *, timeout: float = 2.0, allow_pending: bool = True) -> bytes:
        """Send one full UDS PDU through the active ISO 15765 link and return the reassembled UDS response."""
        hcll = self._uds_link
        if not hcll:
            raise can.CanOperationError("D-PDU hardware UDS link is not active")
        if self.spent:
            raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
        payload = bytes(req)
        if not payload:
            raise ValueError("Empty UDS payload")
        self._drain_uds_leftovers(hcll)
        response = _UdsResponse()
        bus_tag = getattr(self, "_trace_tag", "dpdu")
        tx_id, rx_id = self._uds_ids or (0x710, 0x77A)
        _session_log.record_can_uds("uds_tx", bus_tag, tx_id, payload, extended=tx_id > 0x7FF)
        try:
            resp = self._exchange_uds(hcll, payload, response, timeout, allow_pending)
            _session_log.record_can_uds("uds_rx", bus_tag, rx_id, resp, extended=rx_id > 0x7FF)
            return resp
        except (can.CanError, TimeoutError) as exc:
            # The transport may otherwise retry the same request on hardware
            # or send it again over software ISO-TP after reopening RawMode.
            if response.delivery_uncertain:
                exc.delivery_uncertain = True
            _session_log.record_can_uds_error(bus_tag, tx_id, f"{type(exc).__name__}: {exc}", extended=tx_id > 0x7FF)
            raise
        except Exception as exc:
            _session_log.record_can_uds_error(bus_tag, tx_id, f"{type(exc).__name__}: {exc}", extended=tx_id > 0x7FF)
            raise

    def _exchange_uds(self, hcll: int, payload: bytes, response: _UdsResponse, timeout: float,
                      allow_pending: bool) -> bytes:
        req_sid = payload[0]
        want = positive_prefix(payload)
        pos_mask, pos_pat = (U8 * len(want))(*([0xFF] * len(want))), (U8 * len(want))(*want)
        neg_mask, neg_pat = (U8 * 2)(0xFF, 0xFF), (U8 * 2)(0x7F, req_sid)
        # As ODIS's kernel builds them (TransferDataHelper for `36`, the ODX responses for the rest): acceptance
        # ids numbered from 0 in order, positive first, the negative one matching `7F <SID>`.
        exps = (ExpResp * 2)(
            ExpResp(0, 0, len(want), pos_mask, pos_pat, 0, None),
            ExpResp(1, 1, 2, neg_mask, neg_pat, 0, None),
        )
        tx = (U8 * 4)(0, 0, 0, 0)
        deadline = time.monotonic() + timeout

        def start_primitive(send_cycles: int, tx_bytes: bytes) -> int:
            # Time 0: ODIS fills it so for every primitive (it only matters for cyclic sends)
            ctrl = CopCtrl(0, send_cycles, 1, 0, FlagData(4, tx), 2, C.cast(exps, C.POINTER(ExpResp)))
            buf = (U8 * len(tx_bytes)).from_buffer_copy(tx_bytes) if tx_bytes else None
            hcop_out = U32(0)
            self._call("PDUStartComPrimitive", self.hmod, hcll, COPT_SENDRECV, len(tx_bytes), buf, C.byref(ctrl),
                       None, C.byref(hcop_out))
            self._cop_keep[hcll, hcop_out.value] = (ctrl, buf, tx, exps, pos_mask, pos_pat, neg_mask, neg_pat)
            return hcop_out.value

        hcop = start_primitive(1, payload)
        cop_done = False
        saw_pending = False

        while True:
            while True:
                item = C.POINTER(EventItem)()
                rc = self._call("PDUGetEventItem", self.hmod, hcll, C.byref(item))
                if rc == ERR_EVENT_QUEUE_EMPTY or not item:
                    break
                try:
                    ev = item.contents
                    if ev.ItemType == IT_STATUS and ev.pData:
                        st = C.cast(ev.pData, C.POINTER(U32)).contents.value
                        if st == CLLST_OFFLINE:
                            self.spent = True
                            raise can.CanOperationError(tr("can.dpdu.vci_closed_d_pdu_link"))
                        if st in COPST_DONE:
                            self._cop_keep.pop((hcll, ev.hCop), None)
                            if ev.hCop != hcop:
                                continue
                            if st == COPST_DONE[1]:
                                self.spent = True
                                raise DPduTransferError(tr("can.dpdu.send_cancelled"))
                            cop_done = True
                    elif ev.ItemType == IT_RESULT:
                        raw = response.observe(ev, hcop)
                        if not raw:
                            continue
                        if allow_pending and len(raw) >= 3 and raw[0] == 0x7F and raw[1] == req_sid and raw[2] == 0x78:
                            response.pending = True
                            saw_pending = True
                            pend_rx = (self._uds_ids or (0x710, 0x77A))[1]
                            _session_log.record_can_uds(
                                "uds_pending",
                                getattr(self, "_trace_tag", "dpdu"),
                                pend_rx,
                                raw,
                                extended=pend_rx > 0x7FF,
                            )
                        else:
                            response.data = raw
                    elif ev.ItemType == IT_ERROR:
                        err_code = self._event_error_code(ev)
                        if ev.hCop != hcop:
                            continue
                        self._drain_uds_leftovers(hcll, hcop, response)
                        if err_code == ERR_EVT_RX_TIMEOUT:
                            exc_rx = TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")
                            if saw_pending or response.pending:
                                exc_rx.was_pending = True  # type: ignore[attr-defined]
                            raise exc_rx
                        if not err_code:
                            self.spent = True
                            raise can.CanOperationError(tr("can.dpdu.lost_communication_vci_d_pdu_link"))
                        raise can.CanOperationError(tr(
                            "can.dpdu.d_pdu_uds_protocol_error_0x_err",
                            err_code=f'{err_code:X}',
                        ))
                finally:
                    self._dll.PDUDestroyItem(item)

            if cop_done:
                if response.data is not None:
                    return response.data
                if response.pending and time.monotonic() < deadline:
                    # Fallback if a driver ignores CP_RC78Handling and finishes the primitive on 7F xx 78
                    response.pending = False
                    hcop = start_primitive(0, b"")
                    cop_done = False
                    continue
                exc_done = TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")
                if saw_pending or response.pending:
                    exc_done.was_pending = True  # type: ignore[attr-defined]
                raise exc_done

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if self._try("PDUCancelComPrimitive", self.hmod, hcll, hcop) == 0:
                    self._await_cop_done(hcll, hcop, 0.2, response)
                if (hcll, hcop) in self._cop_keep:
                    self.spent = True  # no confirmed stop, another request could overlap this one
                    response.delivery_uncertain = True
                exc_dl = TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")
                if saw_pending or response.pending:
                    exc_dl.was_pending = True  # type: ignore[attr-defined]
                raise exc_dl
            self._wait(hcll, RX_POLL, cap=min(remaining, CALLBACK_WAIT))

    # ------------------------------------------------------------------ receiving
    def _drain_rx_links(self) -> bool:
        """Take events from whichever links deliver frames: the monitor in RawMode, the id pairs otherwise."""
        busy = False
        for h in ([self.h_rx] if self.h_rx else list(self._rx_id)):
            busy = self._drain(h) or busy
        return busy

    def _rx_loop(self) -> None:
        """Keep the monitor link drained for as long as the link is open.

        The driver queues every frame as an event on the logical link and waits for its owner to take it. As for
        ODIS, its callback wakes this thread when there is something to take; without one (a driver that refuses
        the registration, the fixed-id fallback) it polls. Draining only while an operation runs was fine while the
        link was closed in between; with the link kept open, a quiet period let the queue grow and the next
        operation had to chew through stale frames before its own answer. This thread owns the monitor link; the
        send link stays with the calling thread, which waits for each frame itself."""
        while not self._stop.is_set():
            try:
                with self._rx_lock:
                    busy = self._drain_rx_links()
            except FrameError as exc:
                # One result we would not interpret. The caller retries the read, so the link must stay up.
                with self._rx_ready:
                    self._rx_error, busy = exc, True
                    self._rx_ready.notify_all()
            except BaseException as exc:  # noqa: BLE001 - the link died; whoever asks next gets told
                with self._rx_ready:
                    self._rx_error = exc
                    self.spent = True
                    self._rx_ready.notify_all()
                return
            h_rx = self.h_rx
            wake = self._wake.get(h_rx) if h_rx else None
            if wake is None:
                self._stop.wait(RX_POLL if busy else RX_IDLE_POLL)
            elif not busy:  # taken all there was: sleep until the driver queues more
                wake.wait(CALLBACK_WAIT)
                wake.clear()

    def _check_rx(self) -> None:
        """Re-raise, in the caller's thread, whatever ended the receive thread."""
        if self._rx_error is not None:
            err, self._rx_error = self._rx_error, None
            raise err

    # ------------------------------------------------------------------ driver calls
    def _call(self, fn: str, *args: Any, also_ok: tuple[int, ...] = ()) -> int:
        rc = getattr(self._dll, fn)(*args)
        empty = fn == "PDUGetEventItem" and rc == ERR_EVENT_QUEUE_EMPTY
        if rc and not empty and rc not in also_ok:
            self.spent = True
            raise can.CanOperationError(
                tr("can.dpdu.api_call_failed", function=fn, code=f"{rc:02X}"), error_code=rc
            )
        return rc

    @staticmethod
    def _label(vendor_module_name: bytes | None, key: str = "ModuleName") -> str:
        """`VendorName='X' ModuleName='Y' SerialNumber=…` → "Y" (or "X" for key VendorName)."""
        raw = (vendor_module_name or b"").decode("latin-1", "replace")
        _, mark, tail = raw.partition(f"{key}='")
        return tail.split("'", 1)[0] if mark else ("" if key != "ModuleName" else raw.strip() or "?")

    @property
    def j2534_wrapper(self) -> bool:
        """Another vendor's J2534 driver, which the VW driver reaches through its own local J2534 service. In issue
        #17 (OpenVCX32 this way) it refused raw CAN and passed on only every fifth frame of a memory stream."""
        return bool(self.hmod) and not self.module_is_vci

    @property
    def every_id_raw(self) -> bool:
        """RawMode that sends and receives any CAN id, as the J533 RAM bridge needs. A primed CAN1 passes only the
        priming link's response id to the monitor, and a J2534 wrapper drops most frames of a stream (#17)."""
        return bool(self.h_tx) and not (
            self.spent or self.nonraw or self.uds_only or self.j2534_wrapper
            or self._raw_needs_prime or self._raw_prime_unproven
        )

    def describe(self) -> str:
        """The module actually connected, for the log and the problem report."""
        kind = tr("can.dpdu.vw_vci") if self.module_is_vci else tr("can.dpdu.j2534_through_vw_driver")
        if self.uds_only:
            raw = tr("can.dpdu.uds_iso_tp_only")
        elif self.nonraw:
            raw = tr("can.dpdu.no_raw_can")
        elif self._raw_needs_prime:
            raw = tr("can.dpdu.raw_can_after_starting_iso_tp_link")
        else:
            raw = "raw CAN"
        return f"{self.module_label} ({self.module_vendor or '?'}), {kind}, {raw}"

    def _modules(self, wait: float, *, busy_wait: float = VCI_BUSY_WAIT) -> list[tuple[int, str, str, bool]]:
        """Ready modules as (hMod, name, vendor, is a VW VCI), VW VCIs first — never just the one the driver happens to list first.

        PDUGetModuleIds returns every D-PDU and J2534 driver installed on the PC, in an order that changes between
        calls: a user with 8 modules got them back as 7,5,2,3,1,4,6,8 with the VAS6154A fifth. Connecting the first
        one reached another vendor's J2534 service on 127.0.0.1:4500, which refused it (PDU_ERR_FCT_FAILED), so the
        same PC worked or failed depending on the order. Modules of other vendors are tried only when no VW VCI is
        there at all: our raw-CAN resource is a VAS 6154 one, so for them a clear error is the best outcome."""
        end = time.monotonic() + wait
        busy_end: float | None = None
        while True:
            items = C.POINTER(ModuleItem)()
            self._call("PDUGetModuleIds", C.byref(items))
            vw_avail: list[tuple[int, str, str, bool]] = []
            vw_busy: list[tuple[int, str, str, bool]] = []
            other: list[tuple[int, str, str, bool]] = []
            if items:
                try:
                    if items.contents.NumEntries and not items.contents.pModuleData:
                        raise can.CanInitializationError(tr("can.dpdu.module_list_invalid"))
                    for i in range(items.contents.NumEntries):
                        m = items.contents.pModuleData[i]
                        if m.ModuleStatus not in MODULE_READY:
                            continue
                        raw = (m.pVendorModuleName or b"").decode("latin-1", "replace")
                        is_vw = m.ModuleTypeId == VW_MODULE_TYPE_ID or "Volkswagen" in raw
                        entry = (m.hMod, self._label(m.pVendorModuleName), self._label(m.pVendorModuleName, "VendorName"), is_vw)
                        if is_vw:
                            st = self._label(m.pVendorModuleName, "Status").strip().lower()
                            (vw_busy if st == "busy" else vw_avail).append(entry)
                        else:
                            other.append(entry)
                finally:
                    self._dll.PDUDestroyItem(items)
            if vw_avail:
                self._module_busy = False
                return vw_avail
            if vw_busy:
                now = time.monotonic()
                if busy_end is None:
                    busy_end = now + max(0.0, float(busy_wait))
                if now < busy_end:
                    time.sleep(min(0.5, max(0.01, busy_end - now)))
                    continue
                self._module_busy = True
                return vw_busy
            if other:
                self._module_busy = False
                return other
            if time.monotonic() > end:
                raise can.CanInitializationError(tr("can.dpdu.vas_6154_vnci_not_found_it_plugged"))
            time.sleep(0.5)

    def _rawcan_resource_id(self) -> int:
        """Ask the MDF for the raw-CAN resource on pins 6/14 when 0x30030003 was renumbered (e.g. D-PDU 30.3+)."""
        bus, proto = self._object_id(OBJT_BUSTYPE, NONRAW_BUS), self._object_id(OBJT_PROTOCOL, NONRAW_PROTOCOL)
        pin_ids = [self._object_id(OBJT_PINTYPE, t) for _, t in NONRAW_PINS]
        if bus is None or proto is None or any(p is None for p in pin_ids):
            return 0
        pins = (PinData * len(NONRAW_PINS))(*(PinData(n, pid) for (n, _), pid in zip(NONRAW_PINS, pin_ids)))
        rsc = RscData(bus, proto, len(pins), C.cast(pins, C.POINTER(PinData)))
        return self._find_resource_id(rsc)

    def _create(self, flags: tuple[int, int, int, int]) -> int:
        h, fl = U32(0), (U8 * 4)(*flags)
        rc = int(self._dll.PDUCreateComLogicalLink(self.hmod, None, RAWCAN_OBD6_14, None, C.byref(h),
                                                   C.byref(FlagData(4, fl))))
        if rc != 0 and rc != ERR_COMM_PC_TO_VCI_FAILED:
            rid = self._rawcan_resource_id()
            if rid and rid != RAWCAN_OBD6_14:
                rc = int(self._dll.PDUCreateComLogicalLink(self.hmod, None, rid, None, C.byref(h),
                                                           C.byref(FlagData(4, fl))))
        if rc == ERR_COMM_PC_TO_VCI_FAILED:
            self.spent = True
            raise can.CanOperationError(f"PDUCreateComLogicalLink: D-PDU error 0x{rc:02X}", error_code=rc)
        # Any other refusal means the same thing — this module has no raw CAN on OBD pins 6/14 — so let _open_links try
        # the ODIS-style fixed-id fallback and, if that is refused too, say so in plain words. Seen as 0x50 from a
        # VAS 5054A, 0x01 from another vendor's driver, and 0x10000 on D-PDU 30.3 / 31.1 (#10, #23).
        if rc != 0 or not h.value:
            raise RawModeUnavailable(
                tr(
                    "can.dpdu.adapter_module_label_provides_no_raw_can",
                    module_label=self.module_label,
                    rc=f'{rc:02X}',
                ),
                error_code=rc or ERR_FCT_FAILED,
            )
        self._links.append(h.value)
        return h.value

    def _set_u32(self, hcll: int, param_id: int, cls: int, value: int) -> None:
        v = U32(value)
        item = ParamItem(IT_PARAM, param_id, PT_UNUM32, cls, C.cast(C.pointer(v), C.c_void_p))
        self._call("PDUSetComParam", self.hmod, hcll, C.byref(item))

    def _open_monitor(self, bitrate: int) -> int:
        h = self.h_rx = self._create((0x80, 0, 0, 0x01))  # set at once: a failure from here on still closes it
        for param_id, cls, value in MONITOR_PARAMS:
            self._set_u32(h, param_id, cls, value)
        self._set_u32(h, CP_BAUDRATE, 5, bitrate)
        self._watch(h)
        self._call("PDUConnect", self.hmod, h)
        _, self._mon_cop = self._start(h, COPT_SENDRECV, b"", 0, -1, accept_any=True)
        self._confirm_watch(h)
        return h

    def _start(self, hcll: int, cop: int, data: bytes, send: int, recv: int, *, accept_any: bool = False,
               tx_flag: tuple[int, int, int, int] = (0, 0, 0, 0), also_ok: tuple[int, ...] = ()) -> tuple[int, int]:
        tx = (U8 * 4)(*tx_flag)
        ctrl = CopCtrl(0, send, recv, 0, FlagData(4, tx))
        mask = pattern = resp = None
        if accept_any:
            mask, pattern = (U8 * 1)(0), (U8 * 1)(0)
            resp = ExpResp(0, 1, 1, mask, pattern, 0, None)
            ctrl.NumPossibleExpectedResponses, ctrl.pExpectedResponseArray = 1, C.pointer(resp)
        buf = (U8 * len(data)).from_buffer_copy(data) if data else None
        hcop = U32(0)
        rc = self._call("PDUStartComPrimitive", self.hmod, hcll, cop, len(data), buf, C.byref(ctrl), None,
                        C.byref(hcop), also_ok=also_ok)
        if rc == 0:
            self._cop_keep[hcll, hcop.value] = (ctrl, tx, mask, pattern, resp, buf)
        return rc, hcop.value

    # ------------------------------------------------------------------ events
    def _on_event(self, _event: int, _hmod: int, hcll: int, _cll_tag: Any, _api_tag: Any) -> None:
        """The driver's callback thread: something was queued on `hcll`. Only wakes its reader — the events are
        taken by that thread, with PDUGetEventItem, exactly as before."""
        wake = self._wake.get(hcll)
        if wake is not None:
            self._cb_seen[hcll] = self._cb_seen.get(hcll, 0) + 1
            wake.set()

    def _watch(self, hcll: int) -> None:
        """Have the driver call us when it queues an event on this link, as ODIS does for every link it opens,
        instead of asking it a thousand times a second (each of those asks is a line in the driver's log).
        Called before PDUConnect, like ODIS. A driver that refuses leaves the link on plain polling."""
        self._cb_seen[hcll] = 0
        self._wake[hcll] = threading.Event()  # in place before the first callback can arrive
        if self._try("PDURegisterEventCallback", self.hmod, hcll, self._event_cb) != 0:
            del self._wake[hcll]

    def _confirm_watch(self, hcll: int) -> None:
        """After the link's first primitive: a driver that took the registration but never calls back would leave
        every wait sleeping out its cap, so such a link goes back to polling."""
        if hcll not in self._wake:
            return
        end = time.monotonic() + CALLBACK_CONFIRM_WAIT
        while not self._cb_seen.get(hcll) and time.monotonic() < end:
            time.sleep(0.005)
        if not self._cb_seen.get(hcll):
            self._unwatch(hcll)

    def _unwatch(self, hcll: int) -> None:
        """Take the callback off a link: PDURegisterEventCallback(NULL) once it is disconnected, as ODIS does. On a
        connected link the driver refuses (0x84); the wake event is gone either way, so a late call does nothing."""
        wake = self._wake.pop(hcll, None)
        self._cb_seen.pop(hcll, None)
        if wake is not None:
            self._try("PDURegisterEventCallback", self.hmod, hcll, None)
            wake.set()  # whoever still sleeps on this link must not sleep out its wait

    def drop_callbacks(self) -> None:
        """Unregister every callback while leaving the links as they are: for a bus that is abandoned still in use
        (close_session at exit), so the driver never calls into an interpreter that is shutting down."""
        for hcll in list(self._wake):
            self._unwatch(hcll)

    def _wake_all(self) -> None:
        """Let every sleeper notice `_stop` at once instead of after its wait cap."""
        for wake in list(self._wake.values()):
            wake.set()

    def _wait(self, hcll: int, poll: float, cap: float = CALLBACK_WAIT) -> None:
        """Sleep until the driver has something for this link: its callback, or `poll` on a link without one.
        Cleared after waking, then the caller drains — so an event queued meanwhile is never lost."""
        wake = self._wake.get(hcll)
        if wake is None:
            time.sleep(min(poll, cap))
            return
        wake.wait(cap)
        wake.clear()

    def _driver_status(self, hcll: int, hcop: int, status: int, *, measure_rtt: bool) -> None:
        if status == CLLST_OFFLINE:
            self.spent = True
            raise can.CanOperationError(tr("can.dpdu.vci_closed_d_pdu_link"))
        if status not in COPST_DONE:
            return

        if hcll == self.h_rx:
            # The monitor is a continuous receive. A different primitive can
            # finish normally on this link. Its status says nothing about RX.
            if hcop == self._mon_cop and not self._stop.is_set():
                self._mon_cop = None
                self._cop_keep.pop((hcll, hcop), None)
                self.spent = True
                raise can.CanOperationError(tr("can.dpdu.monitor_stopped"))
            return

        key = (hcll, hcop)
        pending = key in self._tx_in_flight
        started = self._tx_in_flight.pop(key, None)
        self._cop_keep.pop(key, None)
        # Our own timeout cleanup marks the link spent before cancelling.
        # An unsolicited cancellation must never advance a transfer.
        if status == COPST_DONE[1] and pending and not self.spent and not self._stop.is_set():
            self.spent = True
            raise DPduTransferError(tr("can.dpdu.send_cancelled"))
        # Only measure RTT when send() actually had to wait for this primitive: a drain after an
        # idle gap between requests includes the caller's idle time, not VCI latency.
        if measure_rtt and started is not None and not self.nonraw:
            rtt = time.monotonic() - started
            if rtt >= SLOW_TX_RTT_THRESHOLD:
                self._tx_slow_streak += 1
                if (self._tx_slow_streak >= 2 or rtt >= 0.08) and self._tx_window < SLOW_TX_IN_FLIGHT:
                    self._tx_window = SLOW_TX_IN_FLIGHT
            elif rtt < SLOW_TX_RTT_THRESHOLD * 0.5:
                self._tx_slow_streak = 0
                if self._tx_window > MAX_TX_IN_FLIGHT:
                    self._tx_window = MAX_TX_IN_FLIGHT

    def _event_error_code(self, event: EventItem) -> int | None:
        """Adapter faults affect every operation, even if reported on a previous hCoP."""
        code = C.cast(event.pData, C.POINTER(ErrorData)).contents.ErrorCodeId if event.pData else None
        if code in (ERR_EVT_LOST_COMM_TO_VCI, ERR_EVT_VCI_HARDWARE_FAULT):
            self.spent = True
            reason = (tr("can.dpdu.hardware_fault") if code == ERR_EVT_VCI_HARDWARE_FAULT
                      else tr("can.dpdu.lost_communication_vci_d_pdu_link"))
            raise can.CanOperationError(reason, error_code=code)
        return code

    def _driver_error(self, hcll: int, event: EventItem) -> None:
        code = self._event_error_code(event)
        if hcll == self.h_rx:
            return  # ordinary monitor notifications, including idle receive timeouts
        key = (hcll, event.hCop)
        # Fixed-ID links carry both directions. A receive timeout on the
        # listener says nothing about a send primitive on the same link.
        if hcll in self._rx_id and key not in self._tx_in_flight and code == ERR_EVT_RX_TIMEOUT:
            return
        self._tx_in_flight.pop(key, None)
        self._cop_keep.pop(key, None)
        self.spent = True
        raise can.CanOperationError(tr("can.dpdu.vci_could_not_send_frame"), error_code=code)

    def _drain(self, hcll: int, *, measure_rtt: bool = False) -> bool:
        """Take every queued event of one link; results of the monitor link become messages. True if any arrived."""
        got = False
        while True:
            if self._stop.is_set() and self._rx_thread is threading.current_thread():
                return got
            item = C.POINTER(EventItem)()
            rc = self._call("PDUGetEventItem", self.hmod, hcll, C.byref(item))
            if rc == ERR_EVENT_QUEUE_EMPTY or not item:
                return got
            got = True
            try:
                ev = item.contents
                if ev.ItemType == IT_STATUS and ev.pData:
                    status = C.cast(ev.pData, C.POINTER(U32)).contents.value
                    self._driver_status(hcll, ev.hCop, status, measure_rtt=measure_rtt)
                elif ev.ItemType == IT_RESULT and ev.pData and (hcll == self.h_rx or hcll in self._rx_id):
                    self._take_result(C.cast(ev.pData, C.POINTER(ResultData)).contents, self._rx_id.get(hcll))
                elif ev.ItemType == IT_ERROR:
                    self._driver_error(hcll, ev)
            finally:
                self._dll.PDUDestroyItem(item)

    def _queue_received(self, message: can.Message) -> None:
        with self._rx_ready:
            if len(self._pending) == self._pending.maxlen:
                self.rx_queue_drops += 1
                # Between borrowers the queue is a rolling window, discarded
                # by claim(). During an operation a gap invalidates the stream.
                if self.claimed:
                    self.spent = True
                    raise DPduTransferError(tr("can.dpdu.rx_queue_overflow"))
            self._pending.append(message)
            self._rx_ready.notify()

    def _take_result(self, r: ResultData, rx_id: int | None = None) -> None:
        raw = bytes(r.pDataBytes[: min(r.NumDataBytes, 4128)]) if r.NumDataBytes else b""
        flags = bytes(r.RxFlag.pFlagData[: r.RxFlag.NumFlagBytes]) if r.RxFlag.NumFlagBytes else b""
        if len(flags) >= 4 and flags[3] & 0x01:
            trace = self.echo_trace
            if trace is not None:
                trace.append((time.time(), raw, flags))
            # Only RawMode echoes carry the 4-byte CAN ID prefix; skip normal 8-byte TX echoes (already logged on send)
            # and cap unsolicited/short echoes so a noisy VCI never starves the RX thread.
            if (
                rx_id is None
                and _session_log.active_session() is not None
                and len(raw) >= 4
                and getattr(self, "_tx_echo_logged", 0) < 200
            ):
                echo_id = int.from_bytes(raw[:4], "big") & 0x1FFFFFFF
                echo_data = raw[4:]
                if len(echo_data) != 8:
                    self._tx_echo_logged = getattr(self, "_tx_echo_logged", 0) + 1
                    _session_log.record_can_frame(
                        "tx_echo",
                        getattr(self, "_trace_tag", "dpdu"),
                        echo_id,
                        len(flags) >= 3 and bool(flags[2] & 0x01),
                        echo_data,
                        flags=flags,
                    )
            return  # the VCI's echo of a frame we sent
        # One result is one classic CAN frame. Fixed-ID results contain the
        # payload alone. RawMode adds the 4-byte big-endian arbitration ID.
        if len(raw) > (8 if rx_id is not None else 12):
            self.rx_frame_errors += 1
            raise FrameError(
                tr("can.dpdu.d_pdu_unexpected_raw_count_byte_result", raw_count=len(raw))
            )
        if rx_id is not None:
            if raw:
                self._queue_received(can.Message(timestamp=time.time(), arbitration_id=rx_id,
                                                 is_extended_id=False, data=raw))
            return
        if len(raw) < 4:
            if raw:
                self.rx_frame_errors += 1
            return
        self._raw_rx_verified = True
        self._queue_received(can.Message(
            timestamp=time.time(),
            arbitration_id=int.from_bytes(raw[:4], "big") & 0x1FFFFFFF,
            is_extended_id=len(flags) >= 3 and bool(flags[2] & 0x01),
            data=raw[4:],
        ))

    def _recv_internal(self, timeout: float | None) -> tuple[can.Message | None, bool]:
        end = None if timeout is None else time.monotonic() + timeout
        while True:
            with self._rx_ready:
                self._check_rx()
                if self.spent or self._stop.is_set():
                    raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
                if self._pending:
                    msg = self._pending.popleft()
                    _session_log.record_can_frame(
                        "rx",
                        getattr(self, "_trace_tag", "dpdu"),
                        int(msg.arbitration_id),
                        bool(msg.is_extended_id),
                        bytes(msg.data),
                    )
                    return msg, False
                remaining = CALLBACK_WAIT if end is None else end - time.monotonic()
                if remaining <= 0:
                    return None, False
                if self._rx_ready.wait(min(remaining, CALLBACK_WAIT)):
                    continue
            # RawMode sends complete asynchronously on a separate link. If
            # the last send failed there may be no next send to collect its
            # error. Only poll on a quiet wait, at most once per callback cap.
            if (self.h_tx and self._tx_in_flight and time.monotonic() >= self._tx_poll_after
                    and self._tx_lock.acquire(blocking=False)):
                try:
                    if self.h_tx and self._tx_in_flight and not self._stop.is_set() and not self.spent:
                        self._tx_poll_after = time.monotonic() + CALLBACK_WAIT
                        self._drain(self.h_tx)
                finally:
                    self._tx_lock.release()

    def maybe_recycle_tx(self, threshold: int | None = None) -> None:
        """Recycle a worn RawMode TX link — call only between packets, never inside one, while keeping the RX monitor
        untouched.

        Recycling costs a STOPCOMM wait plus several VCI round trips. In the middle of a RAM-loader packet or an
        ISO-TP block that gap outlives the receiver's tolerance and breaks the transfer, so the decision belongs at a
        boundary where a pause is harmless."""
        if self.spent or self.nonraw or self.uds_only or not self.h_tx:
            return
        if self._tx_cop_count < (MAX_RAW_TX_COPS_BEFORE_RECYCLE if threshold is None else threshold):
            return
        if not self._tx_lock.acquire(blocking=False):
            return  # the driver is busy, try again at the next boundary
        recycled = False
        prev_allowlist = self._prime_allowlist
        prev_pair = self._primed_ids
        try:
            end = time.monotonic() + 0.25
            while self._tx_in_flight and time.monotonic() < end:
                self._drain(self.h_tx)
                time.sleep(0.001)
            if not self._tx_in_flight and not self.spent and not self._stop.is_set():
                self._recycle_raw_tx()
                recycled = True
        finally:
            self._tx_lock.release()
        if recycled and self._needs_reprime():
            # Verified on VAS6154A (VW_PDUAPI_27.2): recycling h_tx after 5,000+ TX frames can drop the CAN1
            # prime/allowlist. Re-prime right after releasing _tx_lock so the next operation is never left mute.
            if not self._reprime_with(prev_allowlist, prev_pair):
                self.spent = True

    def _recycle_raw_tx(self) -> None:
        """Reopen the RawMode TX link while keeping the RX monitor running so VCI primitive tables never overflow."""
        if not self.h_tx or self.nonraw or self.uds_only or self._tx_in_flight:
            return
        old_tx = self.h_tx
        if self._tx_started:
            self._tx_started = False
            self._stopcomm(old_tx)
        self._try("PDUDisconnect", self.hmod, old_tx)
        self._destroy_link(old_tx)
        if old_tx in self._links:
            self._links.remove(old_tx)
        self.h_tx = 0
        self._tx_cop_count = 0
        try:
            self.h_tx = self._create((0x80, 0, 0, 0))
            self._call("PDUConnect", self.hmod, self.h_tx)
            self._start(self.h_tx, COPT_STARTCOMM, b"", 0, 0)
            self._tx_started = True
        except BaseException:
            self.spent = True
            raise

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        if self.spent:
            # A dead link costs the full timeout on every frame otherwise, and a retry loop around a reset
            # turns that into minutes of waiting for an answer that can no longer come.
            self._check_rx()
            raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
        if self.uds_only:
            raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_provided_only_uds_iso"))
        fixed_link = self.nonraw.get(msg.arbitration_id)
        if self.nonraw:  # fixed-id links: the id is the link's, the payload goes on its own
            if fixed_link is None:
                ids = ", ".join(f"0x{i:03X}" for i in sorted(self.nonraw))
                raise can.CanOperationError(tr(
                    "can.dpdu.adapter_has_no_raw_can_works_only",
                    ids=ids,
                    arbitration_id=f'{msg.arbitration_id:03X}',
                ))
            payload, flag = bytes(msg.data), (0, 0, 0, 0)
        else:
            self._prime_for(msg.arbitration_id)
            payload = msg.arbitration_id.to_bytes(4, "big") + bytes(msg.data)
            # 29-bit: TxFlag 0x100 (byte 2 bit 0). Static RE of 27.2: the DLL (fcn.180031820) turns that bit alone into
            # the CoP header's ext bit, and the PC protocol layer (RawCan_ubDataReq 0x429cd0) takes ext only from it.
            # The VCI firmware itself is encrypted; only 11-bit sending is verified on hardware.
            flag = (0, 0, 1 if msg.is_extended_id else 0, 0)
        end = time.monotonic() + (5.0 if timeout is None else timeout)
        saw_queue_full = False
        waited = False
        # Fixed-ID links are drained by the RX thread. On RawMode a waiting
        # receiver can check the TX queue too. Neither may consume a completion
        # until the sender has recorded the operation and its native buffers.
        shared = self._rx_lock if fixed_link is not None else self._tx_lock
        while True:
            if not shared.acquire(timeout=max(0.0, end - time.monotonic())):
                # The caller's budget elapsed before the driver saw any frame.
                # A non-blocking send can hit a normal receive poll.
                self._check_rx()
                raise can.CanOperationError(tr("can.dpdu.receiver_busy"))
            try:
                self._check_rx()
                # The raw link can have been recycled while acquiring the lock.
                tx_link = self.h_tx if fixed_link is None else fixed_link
                if self.spent or not tx_link:
                    raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
                self._drain(tx_link, measure_rtt=waited)
                window = MAX_TX_IN_FLIGHT if self.nonraw else self._tx_window
                if len(self._tx_in_flight) < window:
                    started_at = time.monotonic()
                    rc, hcop = self._start(
                        tx_link, COPT_SENDRECV, payload, 1, 0, tx_flag=flag, also_ok=(ERR_TX_QUEUE_FULL,)
                    )
                    if rc == 0:
                        self._tx_in_flight[tx_link, hcop] = started_at
                        self._tx_poll_after = started_at + CALLBACK_WAIT
                        self._tx_cop_count += 1
                        _session_log.record_can_frame(
                            "tx",
                            getattr(self, "_trace_tag", "dpdu"),
                            int(msg.arbitration_id),
                            bool(msg.is_extended_id),
                            bytes(msg.data),
                        )
                        return
                    saw_queue_full = True
                    self._tx_slow_streak = 0
                    self._tx_window = MAX_TX_IN_FLIGHT
                if time.monotonic() > end:
                    # An RX poll on the same link must not consume cancellation
                    # events or race cleanup after we examined the pending set.
                    self._cancel_stalled_tx(tx_link)
                    if saw_queue_full:
                        raise can.CanOperationError(tr("can.dpdu.d_pdu_vci_send_queue_full"))
                    # The previous frame never finished. From the PC side two causes look the same: nothing on the bus
                    # acknowledges it (no ECU power, wiring, termination), or the VCI's own service hung (#113.log). The
                    # empty event queue the driver keeps returning is answered by the DLL locally, so it proves neither.
                    raise can.CanOperationError(tr("can.dpdu.d_pdu_frame_never_went_out_either"))
            finally:
                shared.release()
            waited = True
            time.sleep(0.0005)

    def _cancel_stalled_tx(self, tx_link: int) -> None:
        """Cancel each stalled operation on its own link, under the fixed-ID receive lock."""
        # Mark the link unusable first: _check_rx re-raises whatever killed the receive thread, and if it
        # does, `spent` must already be set or the kept-open session hands this dead bus out again.
        self.spent = True
        stuck_links = set()
        for stuck_link, stuck in list(self._tx_in_flight):
            self._try("PDUCancelComPrimitive", self.hmod, stuck_link, stuck)
            stuck_links.add(stuck_link)
        for link in stuck_links | {tx_link}:
            self._drain(link)
        self._check_rx()

    def _stopcomm(self, link: int) -> None:
        """STOPCOMM on a send link, waiting up to a second for it like ODIS does. Whatever the VCI answers,
        nothing started on this link is in flight any more afterwards."""
        spent = self.spent
        try:
            _, cop = self._start(link, COPT_STOPCOMM, b"", 0, 0)
            self._tx_in_flight[link, cop] = None
            end = time.monotonic() + 1.0
            while (link, cop) in self._tx_in_flight and time.monotonic() < end:
                self._drain(link)
                time.sleep(0.001)
        except Exception:  # noqa: BLE001 - closing goes on whatever the VCI says
            # The failure belongs to the link being closed, not to the bus; a receive thread that died meanwhile
            # (it stores its error before it sets `spent`) still marks it.
            self.spent = spent or (self._rx_error is not None and not isinstance(self._rx_error, FrameError))
        for key in list(self._tx_in_flight):
            if key[0] == link:
                del self._tx_in_flight[key]

    def _stop_links(self) -> None:
        """STOPCOMM on the send link (waiting for it like ODIS does), then cancel the monitor primitive."""
        if self._tx_started:
            self._tx_started = False
            for link in [self.h_tx] if self.h_tx else list(self.nonraw.values()):
                self._stopcomm(link)
        if self._uds_link:
            self._close_uds_link()
        if self._mon_cop is not None:
            try:
                if self._dll.PDUCancelComPrimitive(self.hmod, self.h_rx, self._mon_cop) == 0:
                    self._await_cop_done(self.h_rx, self._mon_cop, MONITOR_CANCEL_WAIT)
            except Exception:  # noqa: BLE001
                pass
            self._mon_cop = None

    def _await_cop_done(self, hcll: int, hcop: int, timeout: float, response: _UdsResponse | None = None) -> None:
        """Read a link's events until `hcop` reports FINISHED/CANCELLED (or `timeout`), destroying every item. Used
        before a link is torn down, so the VCI has acknowledged the stop instead of having it overtaken by the
        disconnect (in #19/#21 the monitor's CANCELLED never arrived: the link was gone 4 ms after the cancel)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            item = C.POINTER(EventItem)()
            if self._try("PDUGetEventItem", self.hmod, hcll, C.byref(item)) != 0 or not item:
                time.sleep(0.005)
                continue
            try:
                ev = item.contents
                if response is not None:
                    response.observe(ev, hcop)
                done = (ev.ItemType == IT_STATUS and bool(ev.pData) and ev.hCop == hcop
                        and C.cast(ev.pData, C.POINTER(U32)).contents.value in COPST_DONE)
            finally:
                self._try("PDUDestroyItem", item)
            if done:
                self._cop_keep.pop((hcll, hcop), None)
                return

    def _teardown(self) -> None:
        # Called after a failed constructor or after the receive thread has stopped.
        self._stop.set()
        self._drop_module()
        if self._dll.PDUDestruct() == 0:
            self._cop_keep.clear()  # includes handles whose individual destroy call failed

    def claim(self) -> None:
        """A borrower must never receive a stopped link or traffic from an idle period."""
        if self.claimed or self._closing:
            raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
        with self._rx_ready:
            if isinstance(self._rx_error, FrameError):
                self._rx_error = None  # a malformed frame from the idle interval
            self._check_rx()
            if self.spent or self._is_shutdown:
                raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
    def claim(self) -> None:
        with self._rx_lock:
            self._check_rx()
            if self.spent or self._is_shutdown:
                raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
            self._pending.clear()
            self.rx_queue_drops = self.rx_frame_errors = 0
            idle_for = (time.monotonic() - self._idle_since) if self._idle_since else 0.0
            self._idle_since = 0.0
            prev_allowlist = self._prime_allowlist
            prev_pair = self._primed_ids
            self.claimed = True
            self._claimed_by = threading.get_ident()
        if idle_for >= 30.0 and self._needs_reprime():
            # Re-establish CAN1 prime/allowlist if a primed VAS6154A stayed idle long enough to drop it.
            if not self._reprime_with(prev_allowlist, prev_pair):
                self.spent = True
                self.claimed = False
                self._claimed_by = None
                raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))

    def shutdown(self) -> None:
        if self._is_shutdown:
            return
        _session_log.record_bus_event("bus_close", bus=getattr(self, "_trace_tag", "dpdu"))
        self.spent = True
        if not self._stop_receiver():
            # Keep the callback and all ctypes objects alive. A later close or
            # open can safely finish teardown once PDUGetEventItem returns.
            with _sessions:
                _retiring[self._driver_id] = self
                _sessions.notify_all()
            return
        super().shutdown()
        self._teardown()
        with _sessions:
            if _retiring.get(self._driver_id) is self:
                del _retiring[self._driver_id]
            _sessions.notify_all()


# ------------------------------------------------------------------ the one kept-open link of this process
OPEN_BUSY_WAIT = 0.45  # grace window across background worker release / teardown handoffs (#424)
_session: DPduBus | None = None
_sessions = threading.Condition()
_opening: threading.Event | None = None  # close can cancel a slow constructor without blocking the GUI
_retiring: dict[int, DPduBus] = {}
# (driver, module) whose RawMode proved to need priming: a link reopened later in this process starts primed, also
# when the ECU cannot confirm it again (it may be sitting in the RAM-Loader by then).
_prime_modules: set[tuple[str, str]] = set()
last_module = ""  # DPduBus.describe() of the last module connected: the problem report names it


def _pop_reapable_retired() -> list[DPduBus]:
    """Called under `_sessions`: detach retired buses whose users and RX threads have stopped so shutdown runs unlocked."""
    ready: list[DPduBus] = []
    for drv_id, bus in list(_retiring.items()):
        if not bus.claimed and not bus._tx_lock.locked() and (bus._rx_thread is None or not bus._rx_thread.is_alive()):
            del _retiring[drv_id]
            ready.append(bus)
    return ready


def _finish_retired() -> None:
    """Reap retired drivers whose users have returned, running DLL teardown outside `_sessions`."""
    for bus in _pop_reapable_retired():
        bus.shutdown()


def open_session(channel: str = "", bitrate: int = 500_000) -> DPduBus:
    """The process's D-PDU link, opened once and kept open between operations.

    Opening asks the driver for its module list again, and that list comes back in a different order every time, so
    closing the link after each operation re-rolled which module gets connected — hence reports of "works only
    after a restart" and "works only while the CAN monitor is open". The driver also spends seconds enumerating its
    own log files on each PDUConstruct. `release_session()` hands the link back, `close_session()` really closes it."""
    global _session, _opening, last_module
    me = threading.get_ident()
    deadline = time.monotonic() + max(0.0, float(OPEN_BUSY_WAIT))
    if not _sessions.acquire(timeout=max(0.0, deadline - time.monotonic())):
        raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
    to_shutdown: list[DPduBus] = []
    reused_live: DPduBus | None = None
    cancelled: threading.Event | None = None
    try:
        if _opening is not None:
            raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
        if _session is not None and _session.claimed and _session._claimed_by == me:
            # Same-thread re-entrant open can never wait out its own claim.
            raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
        while _session is not None and (_session.claimed or _session._closing):
            rem = deadline - time.monotonic()
            if (
                rem <= 0
                or _opening is not None
                or (_session is not None and _session.claimed and _session._claimed_by == me)
            ):
                raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
            _sessions.wait(timeout=rem)
        if _opening is not None:
            raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
        to_shutdown.extend(_pop_reapable_retired())
        live = _session
        if live is not None:
            if not live.spent and (live.channel_key, live.bitrate) == (channel, bitrate):
                live.claimed = True
                live._claimed_by = me
                reused_live = live
            else:
                live._closing = True
                _session = None
                to_shutdown.append(live)
        if reused_live is None:
            last_module = ""
            cancelled = _opening = threading.Event()
    finally:
        _sessions.release()
        for old_bus in to_shutdown:
            old_bus.shutdown()

    if reused_live is not None:
        claim_ok = False
        try:
            reused_live.claim()
            claim_ok = not reused_live.spent
        except can.CanError:
            reused_live.spent = True
        if claim_ok:
            return reused_live
        with _sessions:
            reused_live.claimed = False
            reused_live._claimed_by = None
            reused_live._closing = True
            if _session is reused_live:
                _session = None
            if _opening is not None:
                _sessions.notify_all()
                reused_live.shutdown()
                raise can.CanOperationError(tr("can.dpdu.d_pdu_adapter_busy_another_operation"))
            last_module = ""
            cancelled = _opening = threading.Event()
            _sessions.notify_all()
        reused_live.shutdown()
    assert cancelled is not None

    # Native discovery may wait for a USB device. Other callers can cancel
    # this reservation or receive "busy" without waiting for the DLL.
    try:
        bus = DPduBus(channel, bitrate)
    except BaseException:
        with _sessions:
            _opening = None
            _sessions.notify_all()
        raise

    discard_new = False
    try:
        with _sessions:
            _opening = None
            _sessions.notify_all()
            try:
                if cancelled.is_set():
                    raise can.CanOperationError(tr("common.cancelled_by_user"))
                bus.claim()
                if bus.spent:
                    bus._check_rx()
                    raise can.CanOperationError(tr("can.dpdu.d_pdu_link_no_longer_works"))
                last_module = bus.describe()
                _session = bus
                return bus
            except BaseException:
                bus.claimed = False
                bus._claimed_by = None
                discard_new = True
                raise
            finally:
                _sessions.notify_all()
    finally:
        if discard_new:
            bus.shutdown()


def release_session(bus: DPduBus) -> None:
    """Hand back the link, completing a deferred close if its owner has already left."""
    try:
        if not bus._closing:
            bus.maybe_recycle_tx(RAW_TX_IDLE_RECYCLE_THRESHOLD)
    except Exception:  # noqa: BLE001
        bus.spent = True
    finally:
        retire_now = False
        with _sessions:
            bus._idle_since = time.monotonic()
            bus.claimed = False
            bus._claimed_by = None
            if _retiring.get(bus._driver_id) is bus:
                retire_now = True
            _sessions.notify_all()
        if retire_now:
            bus.shutdown()


def close_session() -> None:
    """Wait for the borrower without taking the handles out from under an active call."""
    global _session
    to_shutdown: list[DPduBus] = []
    bus_to_close: DPduBus | None = None
    with _sessions:
        if _opening is not None:
            _opening.set()
            _sessions.notify_all()
            return
        to_shutdown.extend(_pop_reapable_retired())
        bus = _session
        if bus is not None and not bus._closing:
            bus._closing = True
            if not _sessions.wait_for(lambda: not bus.claimed, timeout=CLOSE_WAIT):
                # At application exit, the driver must not call into a dying
                # interpreter. Signal _stop BEFORE dropping wake events so the
                # RX loop exits promptly and A late release owns final disconnect.
                bus.spent = True
                bus._stop.set()
                with bus._rx_ready:
                    bus._rx_ready.notify_all()
                bus._wake_all()
                _retiring[bus._driver_id] = bus
                _session = None
                _sessions.notify_all()
                bus.drop_callbacks()
            else:
                _session = None
                _sessions.notify_all()
                bus_to_close = bus
    for old_bus in to_shutdown:
        old_bus.shutdown()
    if bus_to_close is not None:
        bus_to_close.shutdown()


atexit.register(close_session)  # a CLI run or a crash must not leave the VCI with a live monitor primitive
