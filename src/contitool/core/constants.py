"""Core firmware constants, flash geometry, RH850 opcodes, VAG CP slots, and bench pinout."""

from __future__ import annotations

import dataclasses
from pathlib import Path
import re
import os
import sys

from contitool.i18n import localized, source_pair, source_text

AUTHOR_CREDIT = "Made by PerkTheFox"
AUTHOR_SITE_URL = "https://vwhacking.antonperk.com"
AUTHOR_SITE_SHORT = "vwhacking.antonperk.com"
AUTHOR_DRIVE2_URL = "https://www.drive2.ru/users/perkthefox/"
AUTHOR_TG_URL = "https://t.me/perkthefox"
AUTHOR_DONATE_TRIBUTE_URL = "https://t.me/tribute/app?startapp=dUo2"
AUTHOR_DONATE_USDT_TON = "UQAqOBO5Yh3Ci2zYidIymqC6SPWrVcV5Erq6-U2trXvH09ol"
AUTHOR_DONATE_USDT_TRC20 = "TESSKf8XFw6jCHcRjGiX6sWJW2AHS76wUD"
AUTHOR_DONATE_BTC = "bc1qltnsw22g5rg5pfcdkzrw08pzjztlx7z6wrtg7x"

# Flash geometry (Continental 3Q0 907 530 xx, Renesas RH850/F1L R7F7010543AFP / R7F7010563AFP)
APP_BASE = 0x0000C200
CFLASH_SIZE = 0x00180000
APP_SIZE = CFLASH_SIZE - APP_BASE   # 1,523,200 bytes (FD_0DATA)
DFLASH_SIZE = 0x00010000            # 65,536 bytes (DataFlash @ 0xFF200000..0xFF20FFFF)
UFLASH_SIZE = 0x00008000            # 32,768 bytes (Extended User Area FBL @ 0x01000000..0x01007FFF)
EEPROM_SIZE = 0x00002000            # 8,192 bytes (External ST M95640 SPI EEPROM, NvM 0x00..0x5F)
OPBT_LEGACY_SIZE = 32               # 32 bytes (OPBT0..OPBT7 @ 0xFF300070..0xFF30008F)
OPBT_SIZE = 36                      # 36 bytes (OPBT0..OPBT8 @ 0xFF300070..0xFF300093)
EXTRA_AREA_SIZE = 256               # 256 bytes (Extra Area @ 0xFF300000..0xFF3000FF)
CFLASH_IDCODE_OFFSET = 0x0000AB00   # 16-byte RH850 SELFID / IDCODE in CodeFlash boot block 5
EXTRA_AREA_OTP_CFL0_OFFSET = 0x40   # 32-bit OTP flags for CodeFlash blocks 0..31 (0xFF300040, bit=0 -> locked)
EXTRA_AREA_OTP_CFL1_OFFSET = 0x44   # 32-bit OTP flags for CodeFlash blocks 32..53 (0xFF300044, bit=0 -> locked)
EXTRA_AREA_OTP_EUA_OFFSET = 0x48    # 32-bit OTP flag for Extended User Area / Uflash (0xFF300048, bit 0=0 -> locked)
EXTRA_AREA_IDCODE_OFFSET = 0x50     # 16-byte RH850 IDCODE in Extra Area (0xFF300050..0xFF30005F)
EXTRA_AREA_SECURITY_OFFSET = 0x60   # 32-bit Security Setting flags in Extra Area (0xFF300060)
IDCODE_SIZE = 16                    # 128-bit (4 x 32-bit words)
CHIP_ID_ADDR = 0xFFCD00E0           # 32-byte RH850 SCDS Chip ID register block (0xFFCD00E0..0xFFCD00FF)
CHIP_ID_SIZE = 32

CFLASH_ADDR_START = 0x00000000
UFLASH_ADDR_START = 0x01000000
DFLASH_ADDR_START = 0xFF200000

DEFAULT_CAVE_VADDR = 0x0016FF80
CAVE_SIZE = 0x26                    # 38 bytes

STOCK_MOVEA_0X40 = b"\x20\x7e\x40\x00"
PATCH_MOVEA_0X10 = b"\x20\x7e\x10\x00"
FBL_PRESENCE_MAGIC = 0x90482442
SHE_M1_RAMKEY_KEY2 = bytes.fromhex("000000000000000000000000000000e5")

# Engineering Mode & Bootloader offsets / RH850 instruction encodings
OTP_ENG_FLAG_OFFSET = 0x0000A167
STOCK_ENG_GATE_HEAD = b"\x40\x0e\xe0\xfe"        # movhi 0xfee0, r0, r1
PATCH_ENG_GATE_HEAD = b"\x00\x52\x7f\x00"        # mov 0, r10; jmp [lp]
STOCK_CCP_BLACKLIST_CMOV = b"\xe0\xe7\x06\xe3"   # cmov nh, 0, r28, r28
PATCH_CCP_BLACKLIST_NOP = b"\x00\x00\x00\x00"    # nop; nop
STOCK_A167_BE = b"\xd2\x0d"                      # be +26
PATCH_A167_NOP = b"\x00\x00"                     # nop
UFLASH_RSA_CMP_OFFSET = 0x342A                   # Default RSA check offset (0x0100342A on HW 521+; 0x01003444 on HW 517/518)
UFLASH_RSA_FN_HEAD_DELTA = 0x2E                  # Offset from RSA verify function entry (0x33FC / 0x3416) to cmov instruction
DEFAULT_UFLASH_RSA_FN_VADDR = 0x010033FC         # Default RSA verify function address in Uflash (HW 521+)
STOCK_UFLASH_RSA_CMOV = b"\xe2\x57\x14\xeb"      # cmov ne, 2, r10, r29
PATCH_UFLASH_RSA_OK = b"\x00\xea\x00\x00"        # mov 0, r29; nop

# RSA-1024 (e = 3) key locations & stock VAG public moduli
FBL_EXP_OFFSET = 0x0000A277
FBL_MOD_OFFSET = 0x0000A2F7
SWAP_KEY_HDR = bytes.fromhex("001b00ffffff") + (b"\x00" * 31) + b"\x03"

DFLASH_SWAP_NVM_OFF = 0xDB00
DFLASH_SWAP_PAY_SIZE = 0x01E0                    # 480 bytes (0xDB04..0xDCE3)
DFLASH_SWAP_CRC_OFF = 0xDCE4
DFLASH_FSC_BASE_OFF = 0xDD00                     # 15 FSC slots (NvM 0x7D..0x8B)
DFLASH_FSC_STRIDE = 0x00C0
DFLASH_FSC_PAY_SIZE = 0x00AB                     # 171 bytes
FSC_SIGNED_BODY_SIZE = 43                        # 0x2B bytes hashed with RIPEMD-160
FSC_TOTAL_SIZE = DFLASH_FSC_PAY_SIZE             # 171 bytes

STOCK_SWAP_MODULUS = bytes.fromhex(
    "99197020dda91d140abba490b5ed099732668677b6fc36c90f44997f58bf1c99"
    "828cdd35b4f5bb764f282e4a4baa9844d565199d70bd6e67c7b2d6c9377757dd"
    "ce12d4a1153259885e5c054bc4b9d58f18830eba93c143560fa4b6b93c79668f"
    "d75b337034841e8ed7aecdb8e60e29fcd560b3f6ecfde2d32b1a7d78418878f9"
)
STOCK_FBL_MODULUS = bytes.fromhex(
    "917de2f4cdf720c951755cfd3d8ae05552eaf22e800d11f8e55102febbe0b1d2"
    "4ffe44ef013dd8cde52cd78d49fa867b0e92c92521be93585186090581a2494c"
    "d34a4d29a8dd99e53bdb9878f9782219c37bc846d4e34bf3ab7cfa4414ee9a3e"
    "7087ebd4702856fffee1031d15f91579c0d24295dfde32e12b7f93aab06dade1"
)

PKCS1_DIGESTINFO_RIPEMD160 = bytes.fromhex("3021300906052b2403020105000414")
PKCS1_DIGESTINFO_SHA1 = bytes.fromhex("3021300906052b0e03021a05000414")

KNOWN_GATEWAY_FECS: dict[int, tuple[str, str]] = {
    0x10000100: source_pair("labels.core.constants.cruise_control_speed_regulation_gra_0x10000100"),
    0x10000200: source_pair("labels.core.constants.adaptive_cruise_control_acc_vag_reserved_0x10000200"),
    0x10000300: source_pair("labels.core.constants.driver_alert_fatigue_detection_mke_0x10000300"),
    0x10001100: source_pair("labels.core.constants.driving_profile_fpa_1_comfort_0x10001100"),
    0x10001200: source_pair("labels.core.constants.driving_profile_fpa_2_normal_0x10001200"),
    0x10001300: source_pair("labels.core.constants.driving_profile_fpa_3_sport_0x10001300"),
    0x10001400: source_pair("labels.core.constants.driving_profile_fpa_4_offroad_0x10001400"),
    0x10001500: source_pair("labels.core.constants.driving_profile_fpa_5_eco_0x10001500"),
    0x10001600: source_pair("labels.core.constants.driving_profile_fpa_6_race_cupra_0x10001600"),
    0x10001700: source_pair("labels.core.constants.driving_profile_fpa_7_individual_0x10001700"),
    0x10001800: source_pair("labels.core.constants.driving_profile_fpa_8_offroad_individual_snow"),
    0x10001900: source_pair("labels.core.constants.driving_profile_fpa_9_allroad_extra_profile"),
    0x10001A00: source_pair("labels.core.constants.driving_profile_fpa_10_ev_e_mode"),
    0x10001B00: source_pair("labels.core.constants.driving_profile_fpa_11_gte_hybrid_0x10001b00"),
}

# Canonical 13-slot SWaP registration order in Continental J533 firmware (slots 0..12 in NvM 0x7C & 0x7D..0x89)
GATEWAY_SWAP_SLOT_ORDER: tuple[int, ...] = (
    0x10000300,  # Slot  0: MKE
    0x10000100,  # Slot  1: GRA
    0x10001100,  # Slot  2: FPA Profile 1 (Comfort)
    0x10001200,  # Slot  3: FPA Profile 2 (Normal)
    0x10001300,  # Slot  4: FPA Profile 3 (Sport)
    0x10001400,  # Slot  5: FPA Profile 4 (Offroad)
    0x10001500,  # Slot  6: FPA Profile 5 (Eco)
    0x10001600,  # Slot  7: FPA Profile 6 (Race / Cupra)
    0x10001700,  # Slot  8: FPA Profile 7 (Individual)
    0x10001800,  # Slot  9: FPA Profile 8 (Offroad Individual / Snow)
    0x10001900,  # Slot 10: FPA Profile 9 (Allroad / Extra)
    0x10001A00,  # Slot 11: FPA Profile 10 (EV / E-Mode)
    0x10001B00,  # Slot 12: FPA Profile 11 (GTE / Hybrid)
)

# DataFlash linear ZDC parameterization datasets (0x0000..0x303F)
ZDC_PASSPORT_PN_OFF = 0x0010     # DID 0xF1A0 (11 ASCII chars)
ZDC_PASSPORT_VER_OFF = 0x0020    # DID 0xF1A1 (4 ASCII chars)
ZDC_PASSPORT_EQUIP_OFF = 0x0028  # DID 0xF1A4 (12 bytes PR / equipment code)
ZDC_MAINGW_FPA_MAP_OFF = 0x032C        # 13-byte Inst0 FPA profile map (S028: 1..9 -> FeC 0x10001100..1900, 10..12 -> 4Motion rotary)
ZDC_MAINGW_FPA_MASK_OFF = 0x0345       # 2-byte BE S030 in ZDC #4: slots kept as the user's last profile (not the menu)
ZDC_MAINGW_FPA_INST1_MAP_OFF = 0x0D0B  # 7-byte Inst1 EV/Hybrid FPA profile map (S153: 1 -> FeC 0x10001A00, 2 -> FeC 0x10001B00)

ZDC_DATASET_SPECS: tuple[tuple[int, str, int, int, str, str], ...] = (
    (0, "RESERVE_0", 0x0080, 0x0080, *source_pair("labels.core.constants.reserved_dataset_slot_0_unused")),
    (1, "MKE", 0x0100, 0x0100, *source_pair("labels.core.constants.driver_alert_fatigue_detection_mke")),
    (2, "SSA_REASONS", 0x0200, 0x0800, *source_pair(
        "labels.core.constants.start_stop_inhibition_reasons_hmi_bap_0x27",
    )),
    (3, "RESERVE_3", 0x0A00, 0x0400, *source_pair(
        "labels.core.constants.reserved_parameter_block_3_byte_19_bit",
    )),
    (4, "MAIN_GW", 0x1340, 0x1100, *source_pair("labels.core.constants.driving_profile_selection_fpa_multiko")),
    (5, "RESERVE_5", 0x1200, 0x012E, *source_pair(
        "labels.core.constants.reserved_parameter_block_5_byte_29_bit",
    )),
    (6, "BEM", 0x2440, 0x0C00, *source_pair("labels.core.constants.14v_lin_alternator_models_bem")),
)

# UDS 0x34 RequestDownload virtual addresses & payload lengths for ZDC blocks 0..6
ZDC_UDS_UPLOAD_MAP: dict[int, tuple[int, int]] = {
    0: (0x00000A00, 0x0080),
    1: (0x00000A80, 0x0100),
    2: (0x00002880, 0x0800),
    3: (0x00003080, 0x0400),
    4: (0x00000B80, 0x1100),
    5: (0x00003E00, 0x012E),
    6: (0x00001C80, 0x0C00),
}

# Fixed English marker (tests and logs search for it); every user-facing place adds the localized text next to it
UNSUPPORTED_DATASET_WARNING = source_text(
    "labels.core.constants.unsupported_dataset_selected_fec_not_supported",
    "en",
)
UNSUPPORTED_DATASET_RU = source_text(
    "labels.core.constants.unsupported_dataset_selected_fec_not_supported",
    "ru",
)

# T20 20-pin J533 bench connector wiring reference
T20_BENCH_PINS: tuple[tuple[int, str, str, str], ...] = (
    (1, "KL30 (+12V)", *source_pair("labels.core.constants.permanent_12v_battery_bench_psu")),
    (14, "KL15 (+12V)", *source_pair("labels.core.constants.ignition_12v_bridge_pin_1_bench")),
    (11, "KL31 (GND)", *source_pair("labels.core.constants.ground_psu_minus_can_adapter_gnd")),
    (19, "Diag CAN-H", *source_pair("labels.core.constants.diagnosis_can_high_500_kbit_s")),
    (9, "Diag CAN-L", *source_pair("labels.core.constants.diagnosis_can_low_500_kbit_s_terminator")),
)

# T18 18-pin MQB Kombi / FPK_E (J285) bench connector wiring reference
T18_KOMBI_BENCH_PINS: tuple[tuple[int, str, str, str], ...] = (
    (1, "KL30 (+12V)", *source_pair("labels.core.constants.permanent_12v_battery_bench_psu_wake_up")),
    (10, "KL31 (GND)", *source_pair("labels.core.constants.ground_psu_minus_can_adapter_gnd")),
    (8, "D2 Coil 1", *source_pair("labels.core.constants.immobilizer_reader_coil_d2_125_khz_non")),
    (9, "D2 Coil 2", *source_pair("labels.core.constants.immobilizer_reader_coil_d2_125_khz_second")),
    (18, "CAN-H", *source_pair("labels.core.constants.instrument_cluster_can_high_500_kbit_s")),
    (17, "CAN-L", *source_pair("labels.core.constants.instrument_cluster_can_low_500_kbit_s")),
)

# Official VW MQB Passat B8 / Kodiaq J764 (T4dg / T4al) 4-pin ELV bench pinout
T4_ELV_BENCH_PINS: tuple[tuple[int, str, str, str], ...] = (
    (1, "CAN-H", *source_pair("labels.core.constants.komfort_can_high_500_kbit_s_j533")),
    (2, "CAN-L", *source_pair("labels.core.constants.komfort_can_low_500_kbit_s_120")),
    (3, "KL30 (+12V)", *source_pair("labels.core.constants.permanent_12v_battery_bench_psu_wake_up_2")),
    (4, "KL31 (GND)", *source_pair("labels.core.constants.ground_psu_minus_can_adapter_gnd")),
)

# Official VAG MQB 13 ACC Radar / J428 (Bosch MRR: 3Q0 / 5Q0 / 3QF, 8-pin T8 4F0 972 708) bench pinout
T8_MRR_BENCH_PINS: tuple[tuple[int, str, str, str], ...] = (
    (8, "KL15 (+12V)", *source_pair("labels.core.constants.mrr_t8_pin8_kl15_12v")),
    (1, "KL31 (GND)", *source_pair("labels.core.constants.ground_psu_minus_can_adapter_gnd")),
    (2, "Ext CAN-H", *source_pair("labels.core.constants.mrr_t8_pin2_ext_can_h")),
    (3, "Ext CAN-L", *source_pair("labels.core.constants.mrr_t8_pin3_ext_can_l")),
)


@dataclasses.dataclass(frozen=True)
class SlotSpec:
    slot: int
    ecu_addr: str
    nvm_id: int
    mask_bit: int | None
    can_suffix: int
    uds_req: str
    uds_resp: str
    off1: int
    off2: int
    rec_size: int
    short_ru: str
    short_en: str
    details_ru: str
    details_en: str
    notes_ru: str
    notes_en: str
    aliases: tuple[str, ...] = ()

    @property
    def short(self) -> str:
        return localized(self.short_ru, self.short_en)

    @property
    def details(self) -> str:
        return localized(self.details_ru, self.details_en)

    @property
    def notes(self) -> str:
        return localized(self.notes_ru, self.notes_en)

    @property
    def cp_tx(self) -> int:
        return 0x17FC0100 | self.can_suffix if self.slot > 0 else 0

    @property
    def cp_rx(self) -> int:
        return 0x17FE0100 | self.can_suffix if self.slot > 0 else 0

    @property
    def crc_off(self) -> int:
        return 0x48 if self.rec_size == 0x42 else 0x44

    @property
    def mask_hex(self) -> str:
        return f"0x{1 << self.mask_bit:04X} (bit {self.mask_bit})" if self.mask_bit is not None else "n/a (+0x0B)"


SLAVE_SLOTS: tuple[SlotSpec, ...] = (
    SlotSpec(
        slot=1,
        ecu_addr="17",
        nvm_id=0x60,
        mask_bit=0,
        can_suffix=0x14,
        uds_req="0x714",
        uds_resp="0x77E",
        off1=0xC000,
        off2=0xC080,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.instrument_cluster_immo_j285", "ru"),
        short_en=source_text("labels.core.constants.instrument_cluster_immo_j285", "en"),
        details_ru=source_text("labels.core.constants.instrument_cluster_virtual_cockpit_ika_wfs_ll", "ru"),
        details_en=source_text("labels.core.constants.instrument_cluster_virtual_cockpit_ika_wfs_ll", "en"),
        notes_ru=(
            source_text("labels.core.constants.besides_component_protection_cp_mqb_cluster_17", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.besides_component_protection_cp_mqb_cluster_17", "en")
        ),
        aliases=("kombi", "cluster", "dash", "ipc"),
    ),
    SlotSpec(
        slot=2,
        ecu_addr="09",
        nvm_id=0x61,
        mask_bit=1,
        can_suffix=0x0E,
        uds_req="0x70E",
        uds_resp="0x778",
        off1=0xC100,
        off2=0xC180,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.central_electrics_bcm_j519", "ru"),
        short_en=source_text("labels.core.constants.central_electrics_bcm_j519", "en"),
        details_ru="Central Electrics / Body Control Module (LL_CentrElectUDS, 5Q0/3Q0 937 08x)",
        details_en="Central Electrics / Body Control Module (LL_CentrElectUDS, 5Q0/3Q0 937 08x)",
        notes_ru=(
            source_text("labels.core.constants.mqb_vehicles_module_09_bcm_participates_component", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.mqb_vehicles_module_09_bcm_participates_component", "en")
        ),
        aliases=("bcm", "centr", "0x09"),
    ),
    SlotSpec(
        slot=3,
        ecu_addr="13",
        nvm_id=0x62,
        mask_bit=2,
        can_suffix=0x57,
        uds_req="0x757",
        uds_resp="0x7C1",
        off1=0xC200,
        off2=0xC280,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.adaptive_cruise_acc_radar_j428", "ru"),
        short_en=source_text("labels.core.constants.adaptive_cruise_acc_radar_j428", "en"),
        details_ru="Adaptive Cruise Control / Front Assist (LL_AdaptCruisContrUDS, 5Q0/3Q0/2Q0 907 572)",
        details_en="Adaptive Cruise Control / Front Assist (LL_AdaptCruisContrUDS, 5Q0/3Q0/2Q0 907 572)",
        notes_ru=(
            source_text("labels.core.constants.full_acc_front_assist_operation_radar_13", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.full_acc_front_assist_operation_radar_13", "en")
        ),
        aliases=("acc", "radar"),
    ),
    SlotSpec(
        slot=4,
        ecu_addr="15",
        nvm_id=0x63,
        mask_bit=3,
        can_suffix=0x15,
        uds_req="0x715",
        uds_resp="0x77F",
        off1=0xC300,
        off2=0xC380,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.airbag_control_unit_j234", "ru"),
        short_en=source_text("labels.core.constants.airbag_control_unit_j234", "en"),
        details_ru="Airbag Control Unit (LL_AirbaUDS, 5Q0/3Q0 959 655)",
        details_en="Airbag Control Unit (LL_AirbaUDS, 5Q0/3Q0 959 655)",
        notes_ru=(
            source_text("labels.core.constants.note_mqb_airbag_module_15_tightly_tied", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.note_mqb_airbag_module_15_tightly_tied", "en")
        ),
        aliases=("airbag", "srs"),
    ),
    SlotSpec(
        slot=5,
        ecu_addr="47",
        nvm_id=0x64,
        mask_bit=4,
        can_suffix=0x6F,
        uds_req="0x76F",
        uds_resp="0x7D9",
        off1=0xC400,
        off2=0xC480,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.sound_system_dsp_amplifier_j525", "ru"),
        short_en=source_text("labels.core.constants.sound_system_dsp_amplifier_j525", "en"),
        details_ru="Sound System / DSP Amplifier — Canton / Dynaudio / Fender / B&O (LL_SoundSysteUDS)",
        details_en="Sound System / DSP Amplifier — Canton / Dynaudio / Fender / B&O (LL_SoundSysteUDS)",
        notes_ru=(
            source_text("labels.core.constants.when_retrofitting_amplifier_47_into_car_had", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.when_retrofitting_amplifier_47_into_car_had", "en")
        ),
        aliases=("sound", "dsp", "amp", "canton", "dynaudio"),
    ),
    SlotSpec(
        slot=6,
        ecu_addr="57",
        nvm_id=0x65,
        mask_bit=5,
        can_suffix=0x6D,
        uds_req="0x76D",
        uds_resp="0x7D7",
        off1=0xC500,
        off2=0xC580,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.tv_tuner_r78", "ru"),
        short_en=source_text("labels.core.constants.tv_tuner_r78", "en"),
        details_ru="TV Tuner Digital Multimedia (LL_TVTunerUDS)",
        details_en="TV Tuner Digital Multimedia (LL_TVTunerUDS)",
        notes_ru=source_text("labels.core.constants.when_retrofitting_into_previously_empty_bank_6", "ru"),
        notes_en=source_text("labels.core.constants.when_retrofitting_into_previously_empty_bank_6", "en"),
        aliases=("tv", "tvtuner"),
    ),
    SlotSpec(
        slot=7,
        ecu_addr="5F",
        nvm_id=0x66,
        mask_bit=6,
        can_suffix=0x73,
        uds_req="0x773",
        uds_resp="0x7DD",
        off1=0xC600,
        off2=0xC680,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.infotainment_mib1_mib2_mib3_j794", "ru"),
        short_en=source_text("labels.core.constants.infotainment_mib1_mib2_mib3_j794", "en"),
        details_ru="Information Electronics 1 — MIB STD / High (LL_InforElectUDS)",
        details_en="Information Electronics 1 — MIB STD / High (LL_InforElectUDS)",
        notes_ru=(
            source_text("labels.core.constants.technisat_preh_mib2_std_active_ika_key", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.technisat_preh_mib2_std_active_ika_key", "en")
        ),
        aliases=("mib", "mib2", "mib3", "infotainment", "mmi"),
    ),
    SlotSpec(
        slot=8,
        ecu_addr="3C",
        nvm_id=0x67,
        mask_bit=7,
        can_suffix=0x4E,
        uds_req="0x74E",
        uds_resp="0x7B8",
        off1=0xC700,
        off2=0xC780,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.lane_change_side_assist_1_master_j769", "ru"),
        short_en=source_text("labels.core.constants.lane_change_side_assist_1_master_j769", "en"),
        details_ru=source_text("labels.core.constants.lane_change_assist_side_assist_master_radar", "ru"),
        details_en=source_text("labels.core.constants.lane_change_assist_side_assist_master_radar", "en"),
        notes_ru=(
            source_text("labels.core.constants.2q0_907_686_generation_side_assist_radars", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.2q0_907_686_generation_side_assist_radars", "en")
        ),
        aliases=("swa", "swa1", "sideassist", "bsd"),
    ),
    SlotSpec(
        slot=9,
        ecu_addr="CF",
        nvm_id=0x68,
        mask_bit=8,
        can_suffix=0x8A,
        uds_req="0x17FC008A",
        uds_resp="0x17FE008A",
        off1=0xC800,
        off2=0xC880,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.lane_change_side_assist_2_slave_j770", "ru"),
        short_en=source_text("labels.core.constants.lane_change_side_assist_2_slave_j770", "en"),
        details_ru="Lane Change Assist 2 Slave Radar (29-bit UDS 0x17FC008A / 0x17FE008A)",
        details_en="Lane Change Assist 2 Slave Radar (29-bit UDS 0x17FC008A / 0x17FE008A)",
        notes_ru=source_text("labels.core.constants.slave_side_assist_2_radar_diagnosed_exclusively", "ru"),
        notes_en=source_text("labels.core.constants.slave_side_assist_2_radar_diagnosed_exclusively", "en"),
        aliases=("swa2", "bsd2"),
    ),
    SlotSpec(
        slot=10,
        ecu_addr="3D",
        nvm_id=0x69,
        mask_bit=9,
        can_suffix=0x2C,
        uds_req="0x72C",
        uds_resp="0x796",
        off1=0xC900,
        off2=0xC980,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.special_function_module_j608", "ru"),
        short_en=source_text("labels.core.constants.special_function_module_j608", "en"),
        details_ru="Special Function Module — Taxi / Police / Driving School (LL_SpeciFunctUDS, 5Q0 907 410)",
        details_en="Special Function Module — Taxi / Police / Driving School (LL_SpeciFunctUDS, 5Q0 907 410)",
        notes_ru=source_text("labels.core.constants.special_purpose_vehicle_module_j608_rare_fleet", "ru"),
        notes_en=source_text("labels.core.constants.special_purpose_vehicle_module_j608_rare_fleet", "en"),
        aliases=("specfunc", "j608", "taxi"),
    ),
    SlotSpec(
        slot=11,
        ecu_addr="A5",
        nvm_id=0x6A,
        mask_bit=10,
        can_suffix=0x4F,
        uds_req="0x74F",
        uds_resp="0x7B9",
        off1=0xCA00,
        off2=0xCA80,
        rec_size=0x42,
        short_ru=source_text("labels.core.constants.front_assist_camera_mfk3_r242", "ru"),
        short_en=source_text("labels.core.constants.front_assist_camera_mfk3_r242", "en"),
        details_ru=source_text("labels.core.constants.front_sensors_driver_assistance_camera_ll", "ru"),
        details_en=source_text("labels.core.constants.front_sensors_driver_assistance_camera_ll", "en"),
        notes_ru=(
            source_text("labels.core.constants.older_3q0_980_654_mfk2_cameras_had", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.older_3q0_980_654_mfk2_cameras_had", "en")
        ),
        aliases=("camera", "mfk3", "frontcam", "adas"),
    ),
    SlotSpec(
        slot=12,
        ecu_addr="8C",
        nvm_id=0x6B,
        mask_bit=11,
        can_suffix=0x7B,
        uds_req="0x17FC007B",
        uds_resp="0x17FE007B",
        off1=0xCB00,
        off2=0xCB80,
        rec_size=0x40,
        short_ru=source_text("labels.core.constants.hybrid_ev_hv_battery_mgmt_bms_j840", "ru"),
        short_en=source_text("labels.core.constants.hybrid_ev_hv_battery_mgmt_bms_j840", "en"),
        details_ru="HV Battery Management BMS_MQB (KN_Hybrid_01 Hybrid_KompSchutz, 29-bit UDS, sz=0x40)",
        details_en="HV Battery Management BMS_MQB (KN_Hybrid_01 Hybrid_KompSchutz, 29-bit UDS, sz=0x40)",
        notes_ru=(
            source_text("labels.core.constants.used_gte_e_golf_phev_vehicles_nvm", "ru")
        ),
        notes_en=(
            source_text("labels.core.constants.used_gte_e_golf_phev_vehicles_nvm", "en")
        ),
        aliases=("bms", "hybrid", "gte", "hvbattery"),
    ),
)

MASTER_SLOT = SlotSpec(
    slot=0,
    ecu_addr="19",
    nvm_id=0x7B,
    mask_bit=None,
    can_suffix=0x00,
    uds_req="0x710",
    uds_resp="0x77A",
    off1=0xDA00,
    off2=0xDA80,
    rec_size=0x42,
    short_ru=source_text("labels.core.constants.gateway_19_app_master_key_master_gfa", "ru"),
    short_en=source_text("labels.core.constants.gateway_19_app_master_key_master_gfa", "en"),
    details_ru=source_text("labels.core.constants.gateway_application_master_key_gfa_nvm_0x7b", "ru"),
    details_en=source_text("labels.core.constants.gateway_application_master_key_gfa_nvm_0x7b", "en"),
    notes_ru=(
        source_text("labels.core.constants.1_gateway_19_own_application_master_key", "ru")
    ),
    notes_en=(
        source_text("labels.core.constants.1_gateway_19_own_application_master_key", "en")
    ),
    aliases=("master", "gw"),
)

ALL_SLOTS: tuple[SlotSpec, ...] = (*SLAVE_SLOTS, MASTER_SLOT)


def clean_user_path(raw: str | Path) -> Path:
    """Normalize user path input (handles quotes & escaped spaces)."""
    if isinstance(raw, Path):
        return raw.expanduser()
    s = raw.strip()
    if len(s) >= 2 and ((s[0] == "'" and s[-1] == "'") or (s[0] == '"' and s[-1] == '"')):
        s = s[1:-1]
    elif sys.platform != "win32" and not re.match(r"[A-Za-z]:[\\/]|\\\\", s):  # a backslash separates Windows paths
        s = re.sub(r"\\([ ()\[\]{}&'!#$~])", r"\1", s)
    return Path(os.path.expanduser(s))
