"""Cross-platform serial & CAN adapter port auto-discovery for CANable / SLCAN / python-can."""

from __future__ import annotations

import dataclasses
import logging
import os
from pathlib import Path
import sys

from contitool.i18n import source_text, tr


@dataclasses.dataclass(frozen=True)
class DetectedCanPort:
    """Discovered serial/CAN channel suitable for SLCAN or native CAN interfaces."""

    device: str
    description: str
    manufacturer: str = ""
    vid: int | None = None
    pid: int | None = None
    is_likely_can: bool = False
    is_canhacker: bool = False

    @property
    def display_label(self) -> str:
        parts = [self.device]
        meta = " — ".join(x for x in (self.description, self.manufacturer) if x and x.lower() != "n/a")
        if meta:
            parts.append(f"({meta})")
        if self.is_likely_can:
            parts.append("★ CAN")
        return " ".join(parts)


SUPPORTED_CAN_INTERFACES: tuple[tuple[str, str, str], ...] = (
    ("slcan", source_text(
        "labels.can.ports.canable_cantact_usb_tin_slcan_serial_500",
        "en",
    ), source_text(
        "labels.can.ports.canable_cantact_usb_tin_slcan_serial_500",
        "ru",
    )),
    ("canhacker", source_text(
        "labels.can.ports.can_hacker_3_x_canhacker_ru_carbus",
        "en",
    ), source_text(
        "labels.can.ports.can_hacker_3_x_canhacker_ru_carbus",
        "ru",
    )),
    ("gs_usb", source_text(
        "labels.can.ports.canable_candlelight_geschwister_schneider_gs_usb",
        "en",
    ), source_text(
        "labels.can.ports.canable_candlelight_geschwister_schneider_gs_usb",
        "ru",
    )),
    ("socketcan", "Linux SocketCAN (can0 / slcan0)", "Linux SocketCAN (can0 / slcan0)"),
    ("pcan", "PEAK-System PCAN-USB (PCAN_USBBUS1)", "PEAK-System PCAN-USB (PCAN_USBBUS1)"),
    ("kvaser", source_text(
        "labels.can.ports.kvaser_leaf_memorator_channel_0",
        "en",
    ), source_text(
        "labels.can.ports.kvaser_leaf_memorator_channel_0",
        "ru",
    )),
    ("vector", source_text("labels.can.ports.vector_vn16xx_channel_0", "en"), source_text("labels.can.ports.vector_vn16xx_channel_0", "ru")),
    ("j2534", "J2534 PassThru (VAS 6154A, Tactrix, Mongoose…; Windows)", "J2534 PassThru (VAS 6154A, Tactrix, Mongoose…; Windows)"),
    ("dpdu", source_text(
        "labels.can.ports.vas_6154_vnci_6154a_d_pdu_odis",
        "en",
    ), source_text(
        "labels.can.ports.vas_6154_vnci_6154a_d_pdu_odis",
        "ru",
    )),
)


def discover_serial_ports() -> list[DetectedCanPort]:
    """Enumerate available serial ports and rank likely CANable / USB-CDC adapters first."""
    try:
        from serial.tools import list_ports
    except ImportError:
        return []

    from contitool.can.canhacker import _is_canhacker_serial

    found: list[DetectedCanPort] = []
    for p in list_ports.comports():
        dev = p.device or ""
        if not dev:
            continue
        # On macOS prefer /dev/cu.* over blocking /dev/tty.*, skip Bluetooth/debug virtual ports
        if sys.platform == "darwin":
            low_dev = dev.lower()
            if "bluetooth" in low_dev or "debug-console" in low_dev or "wlan" in low_dev:
                continue
        desc = (p.description or "").strip()
        mfg = (p.manufacturer or "").strip()
        is_canhacker = _is_canhacker_serial(p.vid, p.pid, desc)
        blob = f"{dev} {desc} {mfg}".lower()
        likely = is_canhacker or any(
            kw in blob
            for kw in ("canable", "slcan", "cantact", "usbmodem", "ttyacm", "stm32", "candlelight", "lawicel", "com")
        )
        if p.vid in (0x16D0, 0x0483, 0x1D50, 0x0403, 0x10C4, 0x1A86):
            likely = True
        found.append(
            DetectedCanPort(
                device=dev,
                description=desc or tr("can.ports.serial_port"),
                manufacturer=mfg,
                vid=p.vid,
                pid=p.pid,
                is_likely_can=likely,
                is_canhacker=is_canhacker,
            )
        )

    found.sort(key=lambda item: (not item.is_likely_can, item.device))
    return found


@dataclasses.dataclass(frozen=True)
class FoundAdapter:
    """An adapter the user can pick: python-can interface + channel, a readable title, and why it can't be used."""

    interface: str
    channel: str
    title: str
    detail: str
    problem: str = ""
    driver: str = ""  # D-PDU driver version, checked before connecting


_DETECTED_NAMES = {"pcan": "PEAK PCAN-USB", "kvaser": "Kvaser", "vector": "Vector", "socketcan": "SocketCAN"}


def is_vnci_adapter(interface: str, port: str = "", title: str = "", module: str = "") -> bool:
    """True when using a VNCI / D-PDU adapter (`dpdu` interface or any J2534/serial adapter matching VNCI)."""
    iface_norm = (interface or "").strip().lower()
    if iface_norm == "dpdu":
        return True
    blob = f"{port} {title} {module}".lower()
    if "vnci" in blob:
        return True
    if iface_norm == "j2534":
        try:
            from contitool.can.j2534 import discover_j2534

            devs = discover_j2534()
        except Exception:  # noqa: BLE001
            devs = []
        port_clean = (port or "").strip().lower()
        usable = [d for d in devs if getattr(d, "usable", False)]
        candidates = (
            [d for d in devs if port_clean in str(getattr(d, "name", "")).lower()]
            if port_clean
            else usable[:1]
        )
        for d in candidates:
            d_blob = f"{getattr(d, 'name', '')} {getattr(d, 'vendor', '')} {getattr(d, 'dll', '')}".lower()
            if "vnci" in d_blob:
                return True
    return False


def _serial_title(p: DetectedCanPort) -> str:
    if "github" in p.description.lower():  # CANable firmware: "CANable2 b158aa7 github.com/normaldotcom/canable2.git"
        return p.description.split()[0]
    if (p.vid, p.pid) == (0x16D0, 0x117E):  # Windows shows only "USB Serial Device (COM4)"
        return "CANable"
    return p.description


_LIBUSB_DLL_DIR_HANDLES: list[object] = []


def find_bundled_libusb_path() -> Path | None:
    """Locate a bundled `libusb-1.0` shared library (`libusb1` / `libusb-package` / PyInstaller `_MEIPASS`)."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = Path(meipass)
        candidates.extend((mp / "libusb-1.0.dll", mp / "usb1" / "libusb-1.0.dll"))
    exe_dir = Path(sys.executable).resolve().parent
    candidates.extend((exe_dir / "libusb-1.0.dll", exe_dir / "_internal" / "libusb-1.0.dll"))
    try:
        import libusb_package  # type: ignore[import-not-found]

        get_path = getattr(libusb_package, "get_library_path", None)
        if callable(get_path):
            pkg_path = get_path()
            if pkg_path:
                candidates.append(Path(pkg_path))
    except Exception:  # noqa: BLE001
        pass
    try:
        import usb1  # type: ignore[import-not-found]

        usb1_file = getattr(usb1, "__file__", None)
        if usb1_file:
            usb1_dir = Path(usb1_file).resolve().parent
            candidates.extend(sorted(usb1_dir.rglob("libusb-1.0.dll")))
            candidates.extend(sorted(usb1_dir.rglob("libusb-1.0.dylib")))
            candidates.extend(sorted(usb1_dir.rglob("libusb-1.0.so*")))
    except Exception:  # noqa: BLE001
        pass
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def ensure_libusb_backend() -> object | None:
    """Ensure PyUSB's `usb.backend.libusb1` singleton is primed before `gs_usb` calls `get_backend()` (#406)."""
    try:
        import usb.backend.libusb1 as libusb1
    except Exception:  # noqa: BLE001
        return None
    backend = libusb1.get_backend()
    if backend is not None:
        return backend
    lib_path = find_bundled_libusb_path()
    if lib_path is not None:
        lib_dir = str(lib_path.parent)
        add_dll_dir = getattr(os, "add_dll_directory", None)
        if callable(add_dll_dir):
            try:
                _LIBUSB_DLL_DIR_HANDLES.append(add_dll_dir(lib_dir))
            except OSError:
                pass
        backend = libusb1.get_backend(find_library=lambda _name, p=str(lib_path): p)
        if backend is not None:
            return backend
    try:
        import libusb_package  # type: ignore[import-not-found]

        find_fn = getattr(libusb_package, "find_library", None)
        if callable(find_fn):
            return libusb1.get_backend(find_library=find_fn)
    except Exception:  # noqa: BLE001
        pass
    return None


def discover_gs_usb() -> list[FoundAdapter]:
    """Discover connected `gs_usb` (CANable candleLight / Geschwister Schneider) USB CAN adapters."""
    try:
        ensure_libusb_backend()
        from gs_usb.gs_usb import GsUsb
        import usb.core
        import usb.util
    except Exception:  # noqa: BLE001 - optional pyusb/gs_usb may be absent
        return []
    devs: list[object] = []
    try:
        devs = list(GsUsb.scan() or ())
    except Exception:  # noqa: BLE001 - GsUsb.scan forces libusb1; WinUSB may use another pyusb backend
        devs = []
    if not devs:
        try:
            devs = list(usb.core.find(find_all=True, custom_match=GsUsb.is_gs_usb_device) or ())
        except Exception:  # noqa: BLE001 - no pyusb backend available
            return []
    out: list[FoundAdapter] = []
    for idx, dev in enumerate(devs):
        raw_usb = getattr(dev, "gs_usb", dev)
        try:
            prod = ""
            try:
                prod = str(getattr(raw_usb, "product", "") or "").strip()
            except Exception:  # noqa: BLE001 - Windows WinUSB string descriptor read may fail without permissions
                prod = ""
            title = prod or "CANable candleLight"
            bus_no = getattr(raw_usb, "bus", None)
            addr_no = getattr(raw_usb, "address", None)
            loc = f" · USB {bus_no}:{addr_no}" if (bus_no is not None and addr_no is not None) else ""
            out.append(FoundAdapter("gs_usb", str(idx), title, f"gs_usb · #{idx}{loc}"))
        finally:
            if raw_usb is not None:
                try:
                    usb.util.dispose_resources(raw_usb)
                except Exception:  # noqa: BLE001
                    pass
    return out


def discover_adapters() -> list[FoundAdapter]:
    """Everything that looks like a CAN adapter: SLCAN serial ports, J2534 drivers, PEAK / Kvaser / Vector / SocketCAN."""
    from contitool.can.canhacker import is_ambiguous_stm32_vcp
    from contitool.can.j2534 import discover_j2534

    found: list[FoundAdapter] = []
    for p in discover_serial_ports():
        if p.is_canhacker:
            found.append(FoundAdapter("canhacker", p.device, "CAN Hacker", f"CAN Hacker · {p.device}"))
            continue
        if p.is_likely_can:
            found.append(FoundAdapter("slcan", p.device, _serial_title(p), f"SLCAN · {p.device}"))
            if is_ambiguous_stm32_vcp(p.vid, p.pid):
                # `0483:5740` is the generic STM32 VCP: SLCAN CANables and CAN Hackers share it, so show both and let
                # the user pick the protocol instead of silently taking the port away from SLCAN users.
                found.append(FoundAdapter("canhacker", p.device, "CAN Hacker",
                                          f"CAN Hacker · {p.device} ({tr("can.ports.same_port_other_protocol")})"))
    from contitool.can.dpdu import discover_dpdu

    # One entry per D-PDU driver, the 27.2 that ships in dpdu/ first: they drive the same VCI, but a machine can hold
    # several (seen on one PC: OE 27.2.0, OS 31.1.0 and VCTOOL 30.4.0) and only one of them talks to a given adapter, so
    # the user picks. With several around, the row has to say which is which, not three times "VAS 6154 / VNCI".
    apis = discover_dpdu()
    for api in apis:
        version = api["version"] or "?"
        variant = api["name"].split("·")[-1].strip().upper().removeprefix("VW_D_PDU_API_").removeprefix("VW_PDUAPI_")
        title = "VAS 6154 / VNCI" if len(apis) == 1 else f"VAS 6154 / VNCI · {variant}"
        found.append(FoundAdapter("dpdu", api["name"], title, f"D-PDU {version} · {api['name']}",
                                  driver=api["version"]))
    for d in discover_j2534():
        if d.usable:
            problem = ""
        elif getattr(d, "missing", False) or d.bits is None:
            problem = tr("can.ports.j2534_driver_dll_missing")
        else:
            problem = tr("can.ports.bits_bit_driver_not_usable", bits=d.bits)
        found.append(FoundAdapter("j2534", d.name, d.name, " · ".join(filter(None, ("J2534", d.vendor))), problem))
    found.extend(discover_gs_usb())
    can_log = logging.getLogger("can")
    level = can_log.level
    can_log.setLevel(logging.ERROR)  # "Kvaser canlib is unavailable" etc. just means not installed
    try:
        import can

        configs = can.detect_available_configs(interfaces=tuple(_DETECTED_NAMES))
    except Exception:  # a vendor library that fails to load just means "not found"
        configs = []
    finally:
        can_log.setLevel(level)
    for cfg in configs:
        iface, ch = str(cfg.get("interface")), str(cfg.get("channel"))
        found.append(FoundAdapter(iface, ch, _DETECTED_NAMES.get(iface, iface), f"{iface} · {ch}"))
    return found
