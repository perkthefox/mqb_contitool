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
from collections.abc import Iterator
import contextlib
import ctypes as C
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import can

from contitool.can.transport import positive_prefix
from contitool.i18n import tr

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
# Known slave ECU UDS pairs behind J533 (17 Kombi / FPK_E, 09 BCM / J519, 13 ACC Radar / MRRevo14F, 2B ELV / J764).
SLAVE_UDS_PAIRS = ((0x714, 0x77E), (0x70E, 0x778), (0x757, 0x7C1), (0x731, 0x79B))
# Non-UDS raw CAN request/response pairs that also need CAN1 priming on primed D-PDU VCIs (e.g. 2B ELV WFS5 0x01B -> 0x01A).
PRIME_RAW_PAIRS = ((0x01B, 0x01A),)
# A VCI that needs CAN1 primed filters the raw monitor to the priming link's response id, so CAN1 is primed with the
# pair of whatever id we are about to send on: gateway UDS, the RAM-loader, a slave ECU UDS channel, or WFS5 0x01B/0x01A.
PRIME_PAIRS = {tx: (tx, rx) for tx, rx in (*NONRAW_PAIRS, *SLAVE_UDS_PAIRS, *PRIME_RAW_PAIRS)}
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
        raise can.CanInitializationError(tr(
            f"На драйверах D-PDU 30 и новее (у вас {shown}) работа сейчас нестабильна: адаптер зависает посреди прошивки "
            "по UDS. Выберите в окне «Подключение» драйвер 27.2 — он идёт вместе с ContiTool — или подтвердите там же "
            "этот драйвер.",
            f"Work on D-PDU drivers 30 and newer (yours is {shown}) is unstable at the moment: the adapter hangs partway "
            "through a UDS flash. Pick driver 27.2 in the Connection dialog — it comes with ContiTool — or confirm this "
            "driver there.",
        ))
    raise can.CanInitializationError(tr(
        f"Драйвер D-PDU {shown} не проверен с ContiTool (проверены {', '.join(SUPPORTED_DRIVERS)}). При подключении он "
        "перепрошьёт VCI под свою версию. Выберите в окне «Подключение» драйвер 27.2 из комплекта ContiTool или "
        "подтвердите там же этот драйвер.",
        f"D-PDU driver {shown} is not verified with ContiTool (verified: {', '.join(SUPPORTED_DRIVERS)}). On connect it "
        "reflashes the VCI to its own version. Pick the driver 27.2 that comes with ContiTool in the Connection dialog, "
        "or confirm this driver there.",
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
            f"Закройте ODIS и VCTool (запущено: {', '.join(busy)}). Пока они работают, адаптер занят ими, а их драйвер "
            "перепрошивает его под свою версию.",
            f"Close ODIS and VCTool (running: {', '.join(busy)}). While they run they hold the adapter, and their "
            "driver reflashes it to its own version.",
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

    def __init__(self, channel: str = "", bitrate: int = 500_000, *, dll: Any = None, module_wait: float = 15.0,
                 **kwargs: Any) -> None:
        self.channel_key, self.bitrate = channel, bitrate  # what open_session matches a kept-open link against
        self.spent = False  # a VCI or link error happened: this link must not be handed to the next operation
        self.claimed = False
        self.module_label = self.module_vendor = ""
        self.module_is_vci = False  # a VW VCI, as opposed to another vendor's J2534 driver the VW driver wraps
        self.driver_version = ""  # of the driver DLL in use ("27.2.0"); empty for a DLL handed in
        if dll is None:
            apis = [a for a in discover_dpdu() if not channel or channel.upper() in a["name"].upper()]
            # The driver the user picked wins over one whose name merely contains it (…_OE vs …_OE_2).
            apis = [a for a in apis if a["name"].upper() == channel.upper()] or apis
            if not apis:
                raise RuntimeError(tr(
                    "D-PDU API (VAS 6154 / VNCI) не найден. Поставьте драйвер «VW D-PDU API» (отдельный пакет, "
                    "ODIS для него не нужен) или положите свою копию его папки в dpdu/ рядом с ContiTool.",
                    "No D-PDU API (VAS 6154 / VNCI) found. Install the \"VW D-PDU API\" driver (a standalone package, "
                    "it does not need ODIS) or copy your own copy of its folder into dpdu/ next to ContiTool.",
                ))
            channel = apis[0]["name"]
            check_driver(apis[0]["version"])
            check_vci_free()
            self.driver_version = apis[0]["version"]
            try:
                dll = C.WinDLL(apis[0]["dll"])  # type: ignore[attr-defined]
            except OSError as exc:  # a 32-bit driver gives a bare "[WinError 193] not a valid Win32 application"
                raise can.CanInitializationError(tr(
                    f"Драйвер D-PDU не загрузился: {apis[0]['dll']} ({exc}). Нужна 64-разрядная версия "
                    "(VW_D-PDU_API_Win_x64), 32-разрядная не подходит.",
                    f"The D-PDU driver did not load: {apis[0]['dll']} ({exc}). It must be the 64-bit build "
                    "(VW_D-PDU_API_Win_x64); a 32-bit one cannot be used.",
                )) from exc
        self._dll = dll
        self._pending: collections.deque[can.Message] = collections.deque(maxlen=RX_QUEUE_MAX)
        # cop -> the logical link it was started on: a fixed-id adapter has one link per CAN id, and a stuck
        # primitive can only be cancelled on its own link
        self._tx_in_flight: dict[int, int] = {}
        self._tx_started_at: dict[int, float] = {}
        self._tx_slow_streak = 0
        self._tx_window = MAX_TX_IN_FLIGHT
        self._tx_cop_count = 0
        self.hmod = self.h_rx = self.h_tx = self._mon_cop = self._uds_link = 0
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
        self._primed_ids: tuple[int, int] | None = None  # the pair CAN1 was last primed with (its receive filter)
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
        # hCoP -> the ctypes objects its PDUStartComPrimitive pointed at, kept until it finishes: ODIS builds them on a
        # stack frame that outlives the primitive, and nothing guarantees this driver copies them all at the call
        self._cop_keep: dict[int, tuple] = {}
        self._vci_updated = False
        reflashing = False
        max_attempts = 2
        attempt = 0
        while attempt < max_attempts:
            attempt += 1
            self._vci_updated = False
            self._call("PDUConstruct", None, None)
            try:
                self._open(bitrate, module_wait)
                self.spent = False  # a failed first attempt set it; this link is healthy and may be kept
                break
            except can.CanError as exc:
                self._teardown()
                if self._vci_updated and not reflashing:
                    reflashing = True
                    max_attempts = 4  # freshly reflashed VCI may still be booting its RTOS on USB re-enumeration
                retryable = (
                    exc.error_code == ERR_COMM_PC_TO_VCI_FAILED
                    or self._vci_updated
                    or (reflashing and exc.error_code == ERR_FCT_FAILED)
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

    def _open(self, bitrate: int, module_wait: float) -> None:
        """Take the first module that actually gives a raw CAN link.

        Accepting a connection proves nothing: a foreign J2534 driver connects happily and only then refuses the
        raw-CAN resource, which reached users as a bare `PDUCreateComLogicalLink: D-PDU error 0x01`. So the links
        are opened inside the candidate loop and a module counts as the right one only once they are up."""
        tried: list[str] = []
        failure = ERR_FCT_FAILED
        last: BaseException | None = None
        for hmod, name, vendor, is_vw in self._modules(module_wait):
            self.hmod, self.module_label, self.module_vendor, self.module_is_vci = hmod, name, vendor, is_vw
            try:
                t_conn = time.monotonic()
                if self._call("PDUModuleConnect", hmod, also_ok=(ERR_FCT_FAILED,)) != 0:
                    if is_vw and time.monotonic() - t_conn >= VCI_UPDATE_MIN_WAIT:
                        # PDUAPI_VW.dll reflashed the VCI ("VAS6154_ERROR: UPDATE complete") and ends the call with 0x01;
                        # a fresh PDUConstruct/PDUModuleConnect after the VCI restarts connects cleanly (#23).
                        self._vci_updated = True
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
            tr(
                f"Ни один модуль D-PDU не дал канал к блоку (пробовали: {', '.join(tried)}). Включите VCI и "
                f"закройте ODIS; если в списке адаптеров есть другой драйвер D-PDU, выберите его. Последняя "
                f"ошибка: {last}",
                f"No D-PDU module provided a link to the ECU (tried: {', '.join(tried)}). Switch the VCI on and "
                f"close ODIS; if the adapter list offers another D-PDU driver, pick that one. Last error: {last}",
            ),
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
                raise can.CanOperationError(tr("D-PDU: не удалось переоткрыть канал UDS ISO-TP",
                                               "D-PDU: could not reopen the UDS ISO-TP link"))
            return
        if self._raw_monitor_deaf:
            if not self._open_nonraw(bitrate, verify=verify):
                self._close_links()
                if not verify or not self._probe_uds_only_fallback(verify=True):
                    raise can.CanOperationError(tr("D-PDU: не удалось переоткрыть резервный канал",
                                                   "D-PDU: could not reopen the fallback link"))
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
                if not self._prime_raw() and not self._prime_raw():
                    # Unprimed links would echo every frame and look healthy: better no link than a mute one.
                    raise can.CanOperationError(tr(
                        "D-PDU: не удалось запустить CAN1 каналом ISO-TP, raw CAN остался бы без связи с блоком",
                        "D-PDU: could not start CAN1 with an ISO-TP link, raw CAN would not reach the ECU",
                    ))
            elif self._raw_prime_unproven:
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
            self._try("PDUDestroyComLogicalLink", self.hmod, h)
        self._links.clear()
        self._cop_keep.clear()
        self.h_rx = self.h_tx = self._mon_cop = self._uds_link = 0
        self._uds_ids = None
        self._tx_cop_count = 0
        self._primed_ids = None
        self.nonraw.clear()
        self._rx_id.clear()
        self._tx_in_flight.clear()
        self._tx_started_at.clear()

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
                     C.byref(cop)) != 0 or not cop.value:
            return False
        hcop, end = cop.value, time.monotonic() + timeout  # ctrl and tx stay referenced until this returns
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
                return status == COPST_DONE[0]
        return False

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
        self._try("PDUDestroyComLogicalLink", self.hmod, hcll)
        if hcll in self._links:
            self._links.remove(hcll)

    def _pause_raw(self) -> None:
        self._stop.set()
        self._wake_all()
        if self._rx_thread is not None:
            self._rx_thread.join(timeout=2.0)
            self._rx_thread = None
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
                       *, verify: bool = True, must_start: bool = False) -> bool:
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
        return opened

    def _prime_paused(self, ids: tuple[int, int] = (0x710, 0x77A), *, restart: bool = False) -> bool:
        """`_prime_raw` while the receive thread may be up: stop it for the prime, and start it again after if it
        was running (or `restart`)."""
        restart = restart or self._rx_thread is not None
        self._stop.set()
        self._wake_all()
        if self._rx_thread is not None:
            self._rx_thread.join(timeout=2.0)
            if not self._rx_thread.is_alive():
                self._rx_thread = None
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
        if not (self._raw_needs_prime or self._raw_prime_unproven) or self.nonraw or self.uds_only:
            return
        self._check_rx()
        if self.h_tx:
            self._drain(self.h_tx)
        if self._prime_paused(want) or self._prime_paused(want):
            return
        self.spent = True  # a monitor filtering out the answers would only look like a silent ECU
        self._check_rx()
        raise can.CanOperationError(tr(
            f"D-PDU: не удалось переключить приём CAN1 на 0x{want[1]:03X} (запуск канала ISO-TP не удался)",
            f"D-PDU: could not switch CAN1 reception to 0x{want[1]:03X} (starting the ISO-TP link failed)",
        ))

    def _prime_key(self) -> tuple[str, str]:
        return self.channel_key, self.module_label

    def _raw_answers_after_prime(self) -> bool:
        """Prime CAN1 and ask `3E 00` through the RawMode links: True if the ECU answers on 0x77A."""
        if isinstance(self._rx_error, FrameError):
            self._rx_error = None
        primed = self._prime_paused(restart=True)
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
            if any(m.arbitration_id == 0x77A for m in list(self._pending)):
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
                yield False
                return
            if not self.hmod:
                self.uds_refusal = "no D-PDU module"
                yield False
                return
            bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
            hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
            protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
            missing = [n for n, v in ((NONRAW_BUS, bus), ("pin HI", hi), ("pin LOW", low)) if v is None]
            if missing or not protos:
                self.uds_refusal = "driver lacks " + ", ".join(missing or [" / ".join(UDS_PROTOCOLS)])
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
                try:
                    if not self._open_uds_link(bus, protos, hi, low, prev_ids[0], prev_ids[1], verify=False):
                        self.spent = True
                except BaseException:  # noqa: BLE001
                    self.spent = True
                yield False
                return
            try:
                yield True
            finally:
                self._close_uds_link()
                try:
                    if not self._open_uds_link(bus, protos, hi, low, prev_ids[0], prev_ids[1], verify=False):
                        self.spent = True
                except BaseException:  # noqa: BLE001
                    self.spent = True
            return
        if not self.hmod:
            self.uds_refusal = "no D-PDU module"
            yield False
            return
        bus = self._object_id(OBJT_BUSTYPE, NONRAW_BUS)
        hi, low = self._object_id(OBJT_PINTYPE, "HI"), self._object_id(OBJT_PINTYPE, "LOW")
        protos = [p for name in UDS_PROTOCOLS if (p := self._object_id(OBJT_PROTOCOL, name)) is not None]
        missing = [n for n, v in ((NONRAW_BUS, bus), ("pin HI", hi), ("pin LOW", low)) if v is None]
        if missing or not protos:
            self.uds_refusal = "driver lacks " + ", ".join(missing or [" / ".join(UDS_PROTOCOLS)])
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
            self._resume_raw()
            yield False
            return
        try:
            yield True
        finally:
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

    def _drain_uds_leftovers(self, hcll: int) -> None:
        while True:
            item = C.POINTER(EventItem)()
            if self._try("PDUGetEventItem", self.hmod, hcll, C.byref(item)) != 0 or not item:
                return
            try:
                ev = item.contents
                if ev.ItemType == IT_STATUS and ev.pData and C.cast(ev.pData, C.POINTER(U32)).contents.value == CLLST_OFFLINE:
                    self.spent = True
                    raise can.CanOperationError(tr("VCI закрыл канал D-PDU", "The VCI closed the D-PDU link"))
            finally:
                self._try("PDUDestroyItem", item)

    def request_uds(self, req: bytes, *, timeout: float = 2.0, allow_pending: bool = True) -> bytes:
        """Send one full UDS PDU through the active ISO 15765 link and return the reassembled UDS response."""
        hcll = self._uds_link
        if not hcll:
            raise can.CanOperationError("D-PDU hardware UDS link is not active")
        payload = bytes(req)
        if not payload:
            raise ValueError("Empty UDS payload")
        req_sid = payload[0]
        self._drain_uds_leftovers(hcll)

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
        keep: list = []  # every struct a started primitive points at lives until this request is over

        def start_primitive(send_cycles: int, tx_bytes: bytes) -> int:
            # Time 0: ODIS fills it so for every primitive (it only matters for cyclic sends)
            ctrl = CopCtrl(0, send_cycles, 1, 0, FlagData(4, tx), 2, C.cast(exps, C.POINTER(ExpResp)))
            buf = (U8 * len(tx_bytes)).from_buffer_copy(tx_bytes) if tx_bytes else None
            keep.append((ctrl, buf))
            hcop_out = U32(0)
            self._call("PDUStartComPrimitive", self.hmod, hcll, COPT_SENDRECV, len(tx_bytes), buf, C.byref(ctrl),
                       None, C.byref(hcop_out))
            return hcop_out.value

        hcop = start_primitive(1, payload)
        cop_done = hcop == 0
        result_bytes: bytes | None = None
        seen_pending_78 = False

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
                            raise can.CanOperationError(tr("VCI закрыл канал D-PDU", "The VCI closed the D-PDU link"))
                        if ev.hCop == hcop and st in COPST_DONE:
                            cop_done = True
                    elif ev.ItemType == IT_RESULT and ev.pData and (ev.hCop == hcop or hcop == 0):
                        r = C.cast(ev.pData, C.POINTER(ResultData)).contents
                        flags = bytes(r.RxFlag.pFlagData[: r.RxFlag.NumFlagBytes]) if r.RxFlag.NumFlagBytes else b""
                        if len(flags) >= 4 and flags[3] & 0x01:
                            continue
                        raw = bytes(r.pDataBytes[: min(r.NumDataBytes, 4128)]) if r.NumDataBytes else b""
                        if allow_pending and len(raw) >= 3 and raw[0] == 0x7F and raw[1] == req_sid and raw[2] == 0x78:
                            seen_pending_78 = True
                        elif raw:
                            result_bytes = raw
                    elif ev.ItemType == IT_ERROR and (ev.hCop == hcop or hcop == 0):
                        err_code = C.cast(ev.pData, C.POINTER(ErrorData)).contents.ErrorCodeId if ev.pData else 0
                        self._drain_uds_leftovers(hcll)
                        if err_code == ERR_EVT_RX_TIMEOUT:
                            raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")
                        if err_code in (ERR_EVT_LOST_COMM_TO_VCI, ERR_EVT_VCI_HARDWARE_FAULT, 0):
                            self.spent = True
                            raise can.CanOperationError(tr(
                                "Потеряна связь с VCI по каналу D-PDU",
                                "Lost communication with VCI on D-PDU link",
                            ))
                        raise can.CanOperationError(tr(
                            f"Ошибка протокола UDS D-PDU (0x{err_code:X})",
                            f"D-PDU UDS protocol error (0x{err_code:X})",
                        ))
                finally:
                    self._dll.PDUDestroyItem(item)

            if cop_done:
                if result_bytes is not None:
                    return result_bytes
                if seen_pending_78 and time.monotonic() < deadline:
                    # Fallback if a driver ignores CP_RC78Handling and finishes the primitive on 7F xx 78
                    seen_pending_78 = False
                    hcop = start_primitive(0, b"")
                    cop_done = hcop == 0
                    continue
                raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")

            if time.monotonic() >= deadline:
                if hcop:
                    self._try("PDUCancelComPrimitive", self.hmod, hcll, hcop)
                    cancel_end = time.monotonic() + 0.2
                    while time.monotonic() < cancel_end:
                        item = C.POINTER(EventItem)()
                        if self._try("PDUGetEventItem", self.hmod, hcll, C.byref(item)) != 0 or not item:
                            break
                        self._try("PDUDestroyItem", item)
                raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")
            self._wait(hcll, RX_POLL)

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
                self._rx_error, busy = exc, True
            except BaseException as exc:  # noqa: BLE001 - the link died; whoever asks next gets told
                self._rx_error = exc
                self.spent = True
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
        if rc not in (0, ERR_EVENT_QUEUE_EMPTY, *also_ok):
            self.spent = True
            raise can.CanOperationError(f"{fn}: D-PDU error 0x{rc:02X}", error_code=rc)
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
        kind = tr("VCI VW", "VW VCI") if self.module_is_vci else tr("J2534 через драйвер VW", "J2534 through the VW driver")
        if self.uds_only:
            raw = tr("только UDS ISO-TP", "UDS ISO-TP only")
        elif self.nonraw:
            raw = tr("без raw CAN", "no raw CAN")
        elif self._raw_needs_prime:
            raw = tr("raw CAN после запуска канала ISO-TP", "raw CAN after starting an ISO-TP link")
        else:
            raw = "raw CAN"
        return f"{self.module_label} ({self.module_vendor or '?'}), {kind}, {raw}"

    def _modules(self, wait: float) -> list[tuple[int, str, str, bool]]:
        """Ready modules as (hMod, name, vendor, is a VW VCI), VW VCIs first — never just the one the driver happens to list first.

        PDUGetModuleIds returns every D-PDU and J2534 driver installed on the PC, in an order that changes between
        calls: a user with 8 modules got them back as 7,5,2,3,1,4,6,8 with the VAS6154A fifth. Connecting the first
        one reached another vendor's J2534 service on 127.0.0.1:4500, which refused it (PDU_ERR_FCT_FAILED), so the
        same PC worked or failed depending on the order. Modules of other vendors are tried only when no VW VCI is
        there at all: our raw-CAN resource is a VAS 6154 one, so for them a clear error is the best outcome."""
        end = time.monotonic() + wait
        while True:
            items = C.POINTER(ModuleItem)()
            self._call("PDUGetModuleIds", C.byref(items))
            vw: list[tuple[int, str, str, bool]] = []
            other: list[tuple[int, str, str, bool]] = []
            if items:
                for i in range(items.contents.NumEntries):
                    m = items.contents.pModuleData[i]
                    if m.ModuleStatus not in MODULE_READY:
                        continue
                    raw = (m.pVendorModuleName or b"").decode("latin-1", "replace")
                    is_vw = m.ModuleTypeId == VW_MODULE_TYPE_ID or "Volkswagen" in raw
                    entry = (m.hMod, self._label(m.pVendorModuleName), self._label(m.pVendorModuleName, "VendorName"), is_vw)
                    (vw if is_vw else other).append(entry)
                self._dll.PDUDestroyItem(items)
            if vw or other:
                return vw or other
            if time.monotonic() > end:
                raise can.CanInitializationError(tr("VAS 6154 / VNCI не найден: подключён ли он и закрыт ли ODIS?",
                                                    "VAS 6154 / VNCI not found: is it plugged in and ODIS closed?"))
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
                    f"Адаптер «{self.module_label}» не даёт сырой канал CAN (ошибка 0x{rc:02X}). ContiTool "
                    "работает только через RawMode на контактах 6/14; его не дают ни чужие драйверы J2534, ни "
                    "часть клонов VNCI — отказ приходит от самого адаптера. Попробуйте другой драйвер D-PDU в "
                    "окне «Подключение»; если и там отказ, этот адаптер не подойдёт.",
                    f"Adapter “{self.module_label}” provides no raw CAN channel (error 0x{rc:02X}). ContiTool "
                    "works only through RawMode on pins 6/14, which neither other vendors' J2534 drivers nor some "
                    "VNCI clones provide — the refusal comes from the adapter itself. Try another D-PDU driver in "
                    "the Connection window; if that is refused too, this adapter cannot be used.",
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
        if rc == 0 and hcop.value:
            self._cop_keep[hcop.value] = (ctrl, tx, mask, pattern, resp, buf)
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
            time.sleep(poll)
            return
        wake.wait(cap)
        wake.clear()

    def _drain(self, hcll: int, *, measure_rtt: bool = False) -> bool:
        """Take every queued event of one link; results of the monitor link become messages. True if any arrived."""
        got = False
        while True:
            item = C.POINTER(EventItem)()
            rc = self._call("PDUGetEventItem", self.hmod, hcll, C.byref(item))
            if rc == ERR_EVENT_QUEUE_EMPTY or not item:
                return got
            got = True
            try:
                ev = item.contents
                if ev.ItemType == IT_STATUS and ev.pData and C.cast(ev.pData, C.POINTER(U32)).contents.value == CLLST_OFFLINE:
                    self.spent = True
                    raise can.CanOperationError(tr("VCI закрыл канал D-PDU", "The VCI closed the D-PDU link"))
                if ev.ItemType == IT_RESULT and ev.pData and (hcll == self.h_rx or hcll in self._rx_id):
                    self._take_result(C.cast(ev.pData, C.POINTER(ResultData)).contents, self._rx_id.get(hcll))
                elif ev.ItemType == IT_STATUS and ev.pData and hcll != self.h_rx:
                    if C.cast(ev.pData, C.POINTER(U32)).contents.value in COPST_DONE:
                        self._tx_in_flight.pop(ev.hCop, None)
                        self._cop_keep.pop(ev.hCop, None)
                        started = self._tx_started_at.pop(ev.hCop, None)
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
                elif ev.ItemType == IT_ERROR and hcll != self.h_rx:
                    # a frame the VCI could not send (e.g. its queue overflowed): fail now, not by a later timeout
                    self._tx_in_flight.pop(ev.hCop, None)
                    self._tx_started_at.pop(ev.hCop, None)
                    self._cop_keep.pop(ev.hCop, None)
                    self.spent = True
                    raise can.CanOperationError(tr("VCI не смог отправить кадр", "The VCI could not send a frame"))
            finally:
                self._dll.PDUDestroyItem(item)

    def _take_result(self, r: ResultData, rx_id: int | None = None) -> None:
        raw = bytes(r.pDataBytes[: min(r.NumDataBytes, 4128)]) if r.NumDataBytes else b""
        flags = bytes(r.RxFlag.pFlagData[: r.RxFlag.NumFlagBytes]) if r.RxFlag.NumFlagBytes else b""
        if len(flags) >= 4 and flags[3] & 0x01:
            trace = self.echo_trace
            if trace is not None:
                trace.append((time.time(), raw, flags))
            return  # the VCI's echo of a frame we sent
        if rx_id is not None:
            # A link with fixed ids carries the payload alone; the id is the one its URID table was set to.
            if raw:
                self._pending.append(can.Message(timestamp=time.time(), arbitration_id=rx_id,
                                                 is_extended_id=False, data=raw[:8]))
            return
        # One result = one frame: 4-byte BE ID + payload, with no length field. Frames of different
        # lengths (the loader also sends 2..5-byte frames) could not be packed unambiguously, so anything longer
        # than one classic frame is an error to retry, never something to guess-split into wrong data.
        if len(raw) < 4:
            return
        if len(raw) > 12:
            raise FrameError(
                tr(f"D-PDU: неожиданный результат {len(raw)} Б (больше одного кадра CAN)",
                   f"D-PDU: unexpected {len(raw)}-byte result (more than one CAN frame)")
            )
        self._raw_rx_verified = True
        self._pending.append(can.Message(
            timestamp=time.time(),
            arbitration_id=int.from_bytes(raw[:4], "big") & 0x1FFFFFFF,
            is_extended_id=len(flags) >= 3 and bool(flags[2] & 0x01),
            data=raw[4:],
        ))

    def _recv_internal(self, timeout: float | None) -> tuple[can.Message | None, bool]:
        end = None if timeout is None else time.monotonic() + timeout
        while not self._pending:
            self._check_rx()  # the receive thread fills the queue; it only stops on a dead link
            if end is not None and time.monotonic() >= end:
                return None, False
            time.sleep(RX_POLL)
        return self._pending.popleft(), False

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
        end = time.monotonic() + 0.25  # let the last frames of the stream finish; they are already on the wire
        while self._tx_in_flight and time.monotonic() < end:
            self._drain(self.h_tx)
            time.sleep(0.001)
        if self._tx_in_flight:
            return  # still busy: the next boundary tries again, and there are thousands of them before the limit
        self._recycle_raw_tx()

    def _recycle_raw_tx(self) -> None:
        """Reopen the RawMode TX link while keeping the RX monitor running so VCI primitive tables never overflow."""
        if not self.h_tx or self.nonraw or self.uds_only or self._tx_in_flight:
            return
        old_tx = self.h_tx
        if self._tx_started:
            self._tx_started = False
            self._stopcomm(old_tx)
        self._try("PDUDisconnect", self.hmod, old_tx)
        self._try("PDUDestroyComLogicalLink", self.hmod, old_tx)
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
            raise can.CanOperationError(tr("D-PDU: канал больше не работает",
                                           "D-PDU: this link no longer works"))
        if self.uds_only:
            raise can.CanOperationError(tr(
                "Этот адаптер D-PDU дал только канал UDS ISO-TP (0x710/0x77A); отправка сырых кадров CAN через него недоступна.",
                "This D-PDU adapter provided only a UDS ISO-TP link (0x710/0x77A); raw CAN frames cannot be sent through it.",
            ))
        if self.nonraw:  # fixed-id links: the id is the link's, the payload goes on its own
            link = self.nonraw.get(msg.arbitration_id)
            if link is None:
                ids = ", ".join(f"0x{i:03X}" for i in sorted(self.nonraw))
                raise can.CanOperationError(tr(
                    f"Этот адаптер не даёт сырой CAN и работает только на идентификаторах {ids}; "
                    f"отправить кадр 0x{msg.arbitration_id:03X} через него нельзя.",
                    f"This adapter has no raw CAN and works only on identifiers {ids}; "
                    f"a frame to 0x{msg.arbitration_id:03X} cannot be sent through it.",
                ))
            payload, tx_link, flag = bytes(msg.data), link, (0, 0, 0, 0)
        else:
            self._prime_for(msg.arbitration_id)
            payload, tx_link = msg.arbitration_id.to_bytes(4, "big") + bytes(msg.data), self.h_tx
            # 29-bit: TxFlag 0x100 (byte 2 bit 0). Static RE of 27.2: the DLL (fcn.180031820) turns that bit alone into
            # the CoP header's ext bit, and the PC protocol layer (RawCan_ubDataReq 0x429cd0) takes ext only from it.
            # The VCI firmware itself is encrypted; only 11-bit sending is verified on hardware.
            flag = (0, 0, 1 if msg.is_extended_id else 0, 0)
        end = time.monotonic() + (5.0 if timeout is None else timeout)
        saw_queue_full = False
        waited = False
        while True:
            self._check_rx()
            self._drain(tx_link, measure_rtt=waited)
            window = MAX_TX_IN_FLIGHT if self.nonraw else self._tx_window
            if len(self._tx_in_flight) < window:
                started_at = time.monotonic()
                rc, hcop = self._start(tx_link, COPT_SENDRECV, payload, 1, 0, tx_flag=flag,
                                       also_ok=(ERR_TX_QUEUE_FULL,))
                if rc == 0:
                    self._tx_in_flight[hcop] = tx_link
                    if hcop:
                        self._tx_started_at[hcop] = started_at
                    self._tx_cop_count += 1
                    return
                saw_queue_full = True
                self._tx_slow_streak = 0
                self._tx_window = MAX_TX_IN_FLIGHT
            waited = True
            if time.monotonic() > end:
                # Mark the link unusable first: _check_rx re-raises whatever killed the receive thread, and if it
                # does, `spent` must already be set or the kept-open session hands this dead bus out again.
                self.spent = True
                stuck_links = set()
                for stuck, stuck_link in list(self._tx_in_flight.items()):
                    self._try("PDUCancelComPrimitive", self.hmod, stuck_link, stuck)
                    stuck_links.add(stuck_link)
                for link in stuck_links | {tx_link}:
                    self._drain(link)
                self._check_rx()
                if saw_queue_full:
                    raise can.CanOperationError(tr(
                        "D-PDU: очередь отправки VCI переполнена",
                        "D-PDU: the VCI send queue is full",
                    ))
                # The previous frame never finished. From the PC side two causes look the same: nothing on the bus
                # acknowledges it (no ECU power, wiring, termination), or the VCI's own service hung (#113.log). The
                # empty event queue the driver keeps returning is answered by the DLL locally, so it proves neither.
                raise can.CanOperationError(tr(
                    "D-PDU: кадр так и не ушёл. Либо его никто не подтверждает на шине (питание блока, "
                    "провода CAN-H/CAN-L, терминатор 120 Ом), либо завис сам VCI (переподключите адаптер).",
                    "D-PDU: the frame never went out. Either nothing on the bus acknowledges it (ECU power, "
                    "CAN-H/CAN-L wiring, 120 Ohm terminator) or the VCI itself hung (reconnect the adapter).",
                ))
            time.sleep(0.0005)

    def _stopcomm(self, link: int) -> None:
        """STOPCOMM on a send link, waiting up to a second for it like ODIS does. Whatever the VCI answers,
        nothing started on this link is in flight any more afterwards."""
        spent = self.spent
        try:
            _, cop = self._start(link, COPT_STOPCOMM, b"", 0, 0)
            if cop:
                self._tx_in_flight[cop] = link
                end = time.monotonic() + 1.0
                while cop in self._tx_in_flight and time.monotonic() < end:
                    self._drain(link)
                    time.sleep(0.001)
        except Exception:  # noqa: BLE001 - closing goes on whatever the VCI says
            # The failure belongs to the link being closed, not to the bus; a receive thread that died meanwhile
            # (it stores its error before it sets `spent`) still marks it.
            self.spent = spent or (self._rx_error is not None and not isinstance(self._rx_error, FrameError))
        for cop in [c for c, owner in self._tx_in_flight.items() if owner == link]:
            del self._tx_in_flight[cop]
            self._tx_started_at.pop(cop, None)

    def _stop_links(self) -> None:
        """STOPCOMM on the send link (waiting for it like ODIS does), then cancel the monitor primitive."""
        if self._tx_started:
            self._tx_started = False
            for link in [self.h_tx] if self.h_tx else list(self.nonraw.values()):
                self._stopcomm(link)
        if self._uds_link:
            self._close_uds_link()
        if self._mon_cop:
            try:
                if self._dll.PDUCancelComPrimitive(self.hmod, self.h_rx, self._mon_cop) == 0:
                    self._await_cop_done(self.h_rx, self._mon_cop, MONITOR_CANCEL_WAIT)
            except Exception:  # noqa: BLE001
                pass
            self._mon_cop = 0

    def _await_cop_done(self, hcll: int, hcop: int, timeout: float) -> None:
        """Read a link's events until `hcop` reports FINISHED/CANCELLED (or `timeout`), destroying every item. Used
        before a link is torn down, so the VCI has acknowledged the stop instead of having it overtaken by the
        disconnect (in #19/#21 the monitor's CANCELLED never arrived: the link was gone 4 ms after the cancel)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            item = C.POINTER(EventItem)()
            if self._try("PDUGetEventItem", self.hmod, hcll, C.byref(item)) != 0 or not item:
                time.sleep(0.005)
                continue
            ev = item.contents
            done = (ev.ItemType == IT_STATUS and bool(ev.pData) and ev.hCop == hcop
                    and C.cast(ev.pData, C.POINTER(U32)).contents.value in COPST_DONE)
            self._try("PDUDestroyItem", item)
            if done:
                self._cop_keep.pop(hcop, None)
                return

    def _teardown(self) -> None:
        self._stop.set()  # before the links go: the receive thread must not poll a handle that is being destroyed
        self._wake_all()
        if self._rx_thread is not None:
            self._rx_thread.join(timeout=2.0)
            self._rx_thread = None
        self._drop_module()
        self._dll.PDUDestruct()

    def claim(self) -> None:
        """Take the kept-open link for one operation: two at once would interleave their frames."""
        if self.claimed:
            raise can.CanOperationError(tr("Адаптер D-PDU занят другой операцией",
                                           "The D-PDU adapter is busy with another operation"))
        self.claimed = True
        try:
            self._check_rx()  # the link may have died while no operation was using it
        except BaseException:  # noqa: BLE001 - `spent` is set, so open_session opens a fresh link instead
            pass
        self._pending.clear()  # bus traffic recorded while nobody was asking for it

    def shutdown(self) -> None:
        if self._is_shutdown:
            return
        super().shutdown()
        self._teardown()


# ------------------------------------------------------------------ the one kept-open link of this process
_session: DPduBus | None = None
# (driver, module) whose RawMode proved to need priming: a link reopened later in this process starts primed, also
# when the ECU cannot confirm it again (it may be sitting in the RAM-Loader by then).
_prime_modules: set[tuple[str, str]] = set()
last_module = ""  # DPduBus.describe() of the last module connected: the problem report names it


def open_session(channel: str = "", bitrate: int = 500_000) -> DPduBus:
    """The process's D-PDU link, opened once and kept open between operations.

    Opening asks the driver for its module list again, and that list comes back in a different order every time, so
    closing the link after each operation re-rolled which module gets connected — hence reports of "works only
    after a restart" and "works only while the CAN monitor is open". The driver also spends seconds enumerating its
    own log files on each PDUConstruct. `release_session()` hands the link back, `close_session()` really closes it."""
    global _session
    live = _session
    if live is not None and not live.spent and (live.channel_key, live.bitrate) == (channel, bitrate):
        live.claim()  # which also notices a link that died while it was idle
        if not live.spent:
            return live
        live.claimed = False  # nobody uses it: close_session may shut it down instead of waiting for it
    close_session()
    bus = DPduBus(channel, bitrate)
    bus.claim()
    _session = bus
    global last_module
    last_module = bus.describe()
    return bus


def release_session(bus: DPduBus) -> None:
    """An operation finished with the link it borrowed; the next one reuses it."""
    try:  # between operations nothing is streaming, so a worn link can go earlier than mid-run
        bus.maybe_recycle_tx(RAW_TX_IDLE_RECYCLE_THRESHOLD)
    except Exception:  # noqa: BLE001
        bus.spent = True
    bus.claimed = False


def close_session() -> None:
    """Really close the kept link: the adapter changed, or the program is quitting.

    An operation can still hold the link — the user may quit in the middle of a flash write. Destroying the
    driver's handles under a worker thread that sits inside a ctypes call takes the driver down with it, so wait
    for the operation and, if it will not let go, leave its handles alone and let the process exit drop them."""
    global _session
    bus, _session = _session, None
    if bus is None:
        return
    end = time.monotonic() + CLOSE_WAIT
    while bus.claimed and time.monotonic() < end:
        time.sleep(0.05)
    if bus.claimed:
        bus.spent = True  # nobody may hand this link out again, but nobody pulls it out from under the operation
        # Its handles stay, but no callback may outlive us: at exit the driver would call into a dying interpreter.
        bus.drop_callbacks()
        return
    bus.shutdown()


atexit.register(close_session)  # a CLI run or a crash must not leave the VCI with a live monitor primitive
