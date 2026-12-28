"""Every part of a `6C` rear view camera dataset as named fields and records, and back to bytes.

Taken from the `rvc_dataset_maker` script of the camera research. An unchanged dataset is rebuilt byte for byte.
Status of a part: known = use seen in the firmware or proven by calculation, chip register = goes unchanged into a
known register of the picture chip, inferred = fits the values, not used = no program in the camera reads it,
spare = filler, unknown = only place and checksum are known, empty = FF filler.
"""
# ruff: noqa
# mypy: ignore-errors

import bisect
import json
import math
import re
import struct
import zlib
from collections import Counter

NOTES: list[str] = []  # what the last edit did besides the changed fields

HEAD, AREA = 0x400, 0x30000
SIZE = HEAD + AREA

_T = []
for _i in range(256):
    for _ in range(8):
        _i = (_i >> 1) ^ (0x8408 if _i & 1 else 0)
    _T.append(_i)


def crc16(data):
    c = 0xFFFF
    for b in data:
        c = (c >> 8) ^ _T[(c ^ b) & 255]
    return c


class Image:
    """Tests "is s..e a block with a correct CRC16 at its end" in constant time per length."""
    step = {}

    def __init__(self, data):
        self.data, self.state, c = data, [0], 0
        for b in data:
            c = (c >> 8) ^ _T[(c ^ b) & 255]
            self.state.append(c)

    def ok(self, s, e):
        n = e - s
        if e >= len(self.state) or n < 4:
            return False
        if n not in self.step:                   # effect of n zero bytes on each state byte
            low, m = [], n
            for v in [1 << b for b in range(16)]:
                for _ in range(m):
                    v = (v >> 8) ^ _T[v & 255]
                low.append(v)
            tab = []
            for shift in (0, 8):
                t = [0] * 256
                for i in range(256):
                    for b in range(8):
                        if i >> b & 1:
                            t[i] ^= low[b + shift]
                tab.append(t)
            self.step[n] = tab
        a, b = self.step[n]
        v = self.state[s] ^ 0xFFFF
        return self.state[e] == a[v & 255] ^ b[v >> 8]


def crc_ok(img, s, e):
    return e <= len(img) and crc16(img[s:e - 2]) == img[e - 2] | img[e - 1] << 8




# offset, struct type, count, name, status ------------------------------------------------------
K, I, X, U, R = "known", "inferred", "unknown", "not used", "chip register"
S, N = "spare", "not used, meaning open"
# Fields whose name starts with did_ are the factory values of the adaptation with that DID.
# park_ fields belong to the guided parking (wheel angles in 0.1 degree at the road wheels, ways in
# mm, times in ms, speeds as sent by the ESP). One tick is 10 ms.
HEADER = [
    (0x00, "5s", 1, "software_version", K), (0x05, "12s", 1, "part_number", K),
    (0x11, "B", 2, "dataset_id_did_F182", K), (0x13, "B", 1, "dataset_id_end", S), (0x14, "I", 1, "layout_stamp", K),
    (0x18, "B", 1, "send_message_before_restart", K), (0x19, "B", 1, "reserved_19", S),
    (0x1A, "B", 1, "wheel_pulse_pair", K), (0x1B, "B", 3, "coding_plausibility_limits_3", K),
    (0x1E, "B", 3, "reserved_1E", S), (0x21, "B", 1, "did_0902", K),
    (0x22, "B", 1, "did_0501_brightness", K), (0x23, "B", 1, "did_0500_colour", K),
    (0x24, "B", 1, "did_0502_contrast", K), (0x25, "B", 1, "did_0506_start_mode", K),
    (0x26, "B", 1, "did_0515_display_position", K), (0x27, "B", 1, "did_051C_control_state", K),
    (0x28, "B", 1, "did_0507_last_mode", K), (0x29, "B", 1, "did_0503_image_delay_timer", K),
    (0x2A, "B", 19, "coding_plausibility_limits", K), (0x3D, "B", 1, "wait_for_activation_line", K),
    (0x3E, "B", 1, "park_guide_0_off_255_by_mode", K),
    (0x3F, "B", 1, "camera_line_debounce", K), (0x40, "B", 1, "overlay_variant_view_mode_1", K),
    (0x41, "B", 1, "overlay_variant_view_mode_2", K), (0x42, "B", 1, "overlay_variant_view_mode_8", K),
    (0x43, "B", 1, "calculated_lines_1_on", K), (0x44, "B", 1, "overlay_variant_view_mode_7", K),
    (0x45, "B", 1, "overlay_variant_not_used", U), (0x46, "B", 1, "wheel_pulses_until_moving", K), (0x47, "B", 1, "voltage_debounce", K),
    (0x48, "B", 2, "coding_plausibility_limits_2", K), (0x4A, "B", 3, "coding_plausibility_limits_4", K), (0x4D, "B", 9, "reserved_4D", S),
    (0x56, "H", 1, "did_051A_bus_sleep_time_before_off", K), (0x58, "H", 1, "did_0517_engine_restart_timer", K),
    (0x5A, "B", 2, "did_02CB_switch_off_times_min", K), (0x5C, "H", 1, "did_0519_reverse_gear_debounce_ticks", K),
    (0x5E, "H", 1, "did_0510_activation_line_pwm", K), (0x60, "H", 1, "did_050E_activation_line_frequency", K),
    (0x62, "H", 1, "did_0509_activation_line_open_ticks", K), (0x64, "H", 1, "did_0512_camera_off_speed", K),
    (0x66, "H", 1, "did_0511_camera_on_speed", K), (0x68, "H", 1, "did_0514_dark_off_speed", K),
    (0x6A, "H", 1, "did_0513_dark_on_speed", K), (0x6C, "H", 1, "did_0516_tire_size", K),
    (0x6E, "h", 1, "park_choose_side_speed", K), (0x70, "h", 1, "park_stop_point_speed", K),
    (0x72, "h", 1, "park_countersteer_speed_above", K), (0x74, "h", 1, "park_choose_side_angle", K),
    (0x76, "h", 1, "park_choose_side_angle_with_blinker", K), (0x78, "h", 1, "park_hold_angle_tolerance", K),
    (0x7A, "h", 1, "park_hold_angle_tolerance_loose", K), (0x7C, "h", 1, "park_countersteer_start_angle", K),
    (0x7E, "h", 1, "park_countersteer_end_tolerance", K), (0x80, "h", 1, "park_countersteer_abort_tolerance_1", K),
    (0x82, "h", 1, "park_countersteer_abort_tolerance_2", K), (0x84, "h", 1, "park_steer_in_angle_min", K),
    (0x86, "h", 1, "park_steer_in_angle_max", K), (0x88, "h", 1, "park_countersteer_angle", K),
    (0x8A, "h", 1, "park_early_countersteer_angle", K), (0x8C, "H", 1, "park_blink_on_time_ms", K),
    (0x8E, "H", 1, "park_forced_screen_0_off", K), (0x90, "H", 1, "camera_start_delay_ticks", K),
    (0x92, "H", 1, "camera_keep_on_ticks", K), (0x94, "H", 1, "camera_ready_timeout_ticks", K),
    (0x96, "H", 1, "reverse_gear_debounce_source_2_ticks", K),
    (0x98, "H", 1, "speed_filter_0_off", K), (0x9A, "H", 18, "supply_voltage_thresholds_raw", K),
    (0xBE, "H", 1, "activation_line_close_ticks", K), (0xC0, "H", 1, "not_read_C0", N),
    (0xC2, "H", 1, "steering_side_hysteresis", K), (0xC4, "H", 1, "steering_side_angle", K),
    (0xC6, "H", 1, "display_start_wait_ticks", K), (0xC8, "H", 8, "reserved_C8", S),
    (0xD8, "i", 9, "park_distance_steps", K), (0xFC, "i", 4, "park_progress_steps_1", K),
    (0x10C, "i", 4, "park_progress_steps_2", K), (0x11C, "i", 1, "park_abort_forward_wrong_angle", K),
    (0x120, "i", 1, "park_abort_backward_wrong_angle", K), (0x124, "i", 1, "park_abort_forward_countersteer", K),
    (0x128, "i", 1, "park_choose_side_max_way", K), (0x12C, "i", 1, "park_steer_in_max_way", K),
    (0x130, "i", 1, "reserved_130", N), (0x134, "i", 2, "park_stop_point_overrun_parts", K),
    (0x13C, "i", 1, "park_countersteer_abort_way", K), (0x140, "i", 1, "park_steer_in_confirm_way", K),
    (0x144, "i", 1, "park_way_to_countersteer_point", K), (0x148, "i", 1, "park_way_to_end", K),
    (0x14C, "i", 1, "park_way_after_end", K), (0x150, "i", 1, "reserved_150", N),
    (0x154, "i", 1, "park_abort_forward_right_angle", K), (0x158, "i", 1, "park_early_countersteer_min_way", K),
    (0x15C, "i", 1, "park_steer_in_confirm_time_-1_off", K), (0x160, "i", 1, "park_choose_side_time", K),
    (0x164, "i", 1, "park_stop_point_time", K), (0x168, "i", 1, "park_max_time", K),
    (0x16C, "i", 1, "park_wait_before_new_start", K),
    (0x170, "h", 12, "steering_table_1_road_wheel_angle_0.1deg", K),
    (0x188, "h", 12, "steering_table_2_road_wheel_angle_0.1deg", K),
    (0x1A0, "h", 12, "steering_table_3_road_wheel_angle_0.1deg", K),
    (0x1B8, "h", 12, "steering_table_4_road_wheel_angle_0.1deg", K),
    (0x1D0, "h", 12, "steering_axis_steering_wheel_angle_0.1deg", K),
    (0x1E8, "H", 12, "line_open_circuit_limit_raw", K), (0x200, "H", 12, "line_short_to_ground_limit_raw", K),
    (0x218, "H", 12, "line_off_short_to_battery_limit_raw", K), (0x230, "H", 12, "line_on_short_to_battery_limit_raw", K),
    (0x248, "H", 12, "camera_supply_axis_raw", K),
]


def camera(base, name, lens):
    return [
        (base, "H", 2, name + "_picture_size_px", K), (base + 4, "f", 2, name + "_pixel_pitch_mm", K),
        (base + 0xC, "f", 2, name + "_picture_centre_px", K), (base + 0x14, "f", 1, name + "_scale_x", K),
        (base + 0x18, "f", 1, name + "_focal_length_mm", K), (base + 0x1C, "H", 2, name + "_lens_by_table_remove_and_add", K),
        (base + 0x20, "f", 1, name + "_lens_factor_without_table", K),
        (base + 0x24, "f", 1, name + "_not_read_24", S), (base + 0x28, "f", 3, name + "_translation_mm", K),
        (base + 0x34, "f", 9, name + "_rotation_matrix", K), (base + 0x58, "I", 1, name + "_lens_point_count", lens),
        (base + 0x5C, "f", 2, name + "_lens_angle_step_and_last_deg", U),
        (base + 0x64, "f", 1, name + "_lens_table_address_set_by_program", U)]


# The two calibration programs load this whole block, the main program uses 10-18, 70-C7 and 110-113.
CAR = [
    (0x00, "f", 1, "car_width_mm", K), (0x04, "f", 1, "width_with_mirrors_mm", U), (0x08, "f", 1, "front_wheels_outside_width_mm", U),
    (0x0C, "f", 1, "rear_wheels_outside_width_mm", U), (0x10, "f", 1, "rear_overhang_mm", K), (0x14, "f", 1, "wheelbase_mm", K),
    (0x18, "f", 1, "max_wheel_angle_for_lines_deg", K),
    (0x1C, "f", 1, "not_read_1C", N), (0x20, "f", 1, "not_read_20", S), (0x24, "f", 1, "not_read_24", N), (0x28, "f", 1, "car_length_mm", U),
    (0x2C, "f", 1, "not_read_2C", S), (0x30, "f", 1, "not_read_30", N),
    (0x34, "f", 1, "camera_height_part_1_other_value_mm", U), (0x38, "f", 1, "camera_height_part_1_mm", K),
    (0x3C, "f", 1, "tow_ball_behind_rear_axle_mm", U), (0x40, "f", 1, "tow_ball_sideways_mm", U),
    (0x44, "f", 1, "tow_ball_height_mm", U), (0x48, "f", 1, "tow_ball_diameter_mm", U), (0x4C, "f", 1, "not_read_4C", S), (0x50, "f", 1, "camera_height_part_2_mm", K), (0x54, "f", 1, "camera_sideways_mm", K),
    (0x58, "f", 1, "camera_behind_rear_axle_mm", K), (0x5C, "f", 1, "camera_height_mm", K),
    (0x60, "f", 3, "camera_alpha_beta_gamma_deg", K), (0x6C, "f", 1, "not_read_6C", N),
] + camera(0x70, "camera", U) + [
    (0xD8, "h", 8, "calibration_marker_corners_x_px", K), (0xE8, "h", 8, "calibration_marker_corners_y_px", K),
    (0xF8, "h", 1, "calibration_marker_corner_count", K), (0xFA, "h", 1, "calibration_mark_outline_min_px", K),
    (0xFC, "h", 1, "calibration_mark_outline_expected_px", K), (0xFE, "h", 1, "calibration_mark_outline_max_px", K),
    (0x100, "h", 1, "calibration_spot_outline_min_px", K), (0x102, "h", 1, "calibration_spot_outline_expected_px", U),
    (0x104, "h", 1, "calibration_spot_outline_max_px", K), (0x106, "h", 1, "calibration_spot_diameter_min_px", K),
    (0x108, "h", 1, "calibration_spot_diameter_expected_px", U), (0x10A, "h", 1, "calibration_spot_diameter_max_px", K),
    (0x10C, "h", 1, "calibration_spot_max_unevenness", K), (0x10E, "h", 1, "calibration_100_sizes_from_geometry", K),
    (0x110, "H", 1, "calibration_max_distance_error_mm", K),
    (0x112, "H", 1, "calibration_target_row_choice", K),
    (0x114, "f", 2, "calibration_far_pixel_pitch_mm", K), (0x11C, "h", 2, "calibration_far_picture_centre_0.1px", K),
    (0x120, "h", 1, "calibration_far_row_shift_px_per_choice", K), (0x122, "h", 3, "calibration_height_search_min_max_step_mm", K),
    (0x128, "h", 2, "calibration_max_mean_and_peak_error_px", K), (0x12C, "h", 3, "calibration_not_read_12C", N),
    (0x132, "H", 3, "ground_points_count_x_z", K),
] + camera(0x138, "nominal_camera", K) + [
    (0x1A0, "b", 32, "ground_points_step_x_100mm", K), (0x1C0, "b", 32, "ground_points_step_z_100mm", K)]


# Names from older versions of this program: such folders can still be built.
OLD_HEADER = [
    (0x13, "B", 5, "reserved_13"),
    (0x45, "B", 1, "reserved_45"),
    (0x11, "B", 2, "dataset_id"), (0x18, "B", 1, "wait_before_restart"),
    (0x1A, "B", 1, "display_input_check_variant"), (0x21, "B", 1, "default_adaptation_21"),
    (0x22, "B", 1, "picture_setting_1_percent"), (0x23, "B", 1, "picture_setting_2_percent"),
    (0x24, "B", 1, "picture_setting_3_percent"), (0x25, "B", 5, "default_adaptations_25"),
    (0x3D, "B", 1, "camera_line_mode"), (0x3E, "B", 1, "reserved_3E"), (0x40, "B", 3, "overlay_variant_per_mode"),
    (0x44, "B", 1, "overlay_variant_mode_5"), (0x46, "B", 1, "steering_table_setting"),
    (0x4A, "B", 12, "reserved_4A"), (0x56, "H", 1, "wheel_circumference_mm"), (0x58, "H", 1, "default_adaptation_58"),
    (0x5A, "B", 2, "default_switch_off_times_min"), (0x5C, "H", 1, "default_adaptation_5C"),
    (0x5E, "H", 8, "default_adaptations_5E"), (0x6E, "H", 21, "vehicle_motion_limits_16bit"),
    (0x98, "H", 1, "steering_filter_0_off"), (0xBE, "H", 1, "camera_line_timeout_ticks"),
    (0xC0, "H", 3, "reserved_C0"), (0xD8, "i", 9, "distance_steps"), (0xFC, "i", 29, "vehicle_motion_limits_32bit"),
    (0x1E8, "H", 12, "camera_supply_curve_1_raw"), (0x200, "H", 12, "camera_supply_curve_2_raw"),
    (0x218, "H", 12, "camera_supply_curve_3_raw"), (0x230, "H", 12, "camera_supply_curve_4_raw"),
]
LAYOUT_STAMP = 0x63098C3C   # firmware 0231 compares it. As a date: 27 Aug 2022. Same in all datasets seen.
OLD_CAR = [
    (0xF8, "h", 12, "calibration_settings_1"), (0x110, "H", 1, "calibration_max_distance_error"),
    (0x112, "H", 1, "calibration_error_code_choice"), (0x114, "h", 15, "calibration_settings_2"),
    (0x04, "f", 1, "width_2_mm"), (0x08, "f", 1, "width_3_mm"), (0x0C, "f", 1, "width_4_mm"), (0x1C, "f", 2, "not_read_1C"),
    (0x2C, "f", 3, "not_read_2C"), (0x3C, "f", 5, "not_read_3C"), (0xCC, "f", 3, "camera_lens_limits"),
    (0x102, "h", 1, "calibration_not_read_102"), (0x108, "h", 1, "calibration_not_read_108"),
    (0x194, "f", 3, "nominal_camera_lens_limits"), (0x122, "h", 8, "calibration_not_read_122"),
    (0x8C, "H", 2, "camera_flags"), (0x90, "f", 2, "camera_not_read"),
    (0x154, "H", 2, "nominal_camera_flags"), (0x158, "f", 2, "nominal_camera_not_read"),
]


def rename_old(table, values):
    """Takes fields with an old name apart into the fields that now cover the same bytes."""
    old = [x for x in (OLD_HEADER if table is HEADER else OLD_CAR) if x[3] in values
           and (len(values[x[3]]) if isinstance(values[x[3]], list) else 1) != {y[3]: y[2] for y in table}.get(x[3])]
    if not old:
        return values
    values, buf, done = dict(values), bytearray(0x400), set()
    for off, t, n, name in old:
        v = values.pop(name)
        v = v if isinstance(v, list) else [v]
        if len(v) != n:
            raise ValueError("%s needs %d values, got %d" % (name, n, len(v)))
        struct.pack_into("<%d%s" % (n, t), buf, off, *v)
        done.update(range(off, off + struct.calcsize("<%d%s" % (n, t))))
    now = [x for x in table if x[3] not in values and x[0] in done]
    return values | struct_read(buf, 0, now)


def struct_read(img, base, table):
    out = {}
    for off, t, n, name, _ in table:
        v = struct.unpack_from("<" + (t if t.endswith("s") else "%d%s" % (n, t)), img, base + off)
        if t.endswith("s"):
            v = v[0].decode("latin1")
        elif n == 1:
            v = v[0]
        else:
            v = list(v)
        out[name] = v
    return out


def struct_write(img, base, table, values):
    names = {x[3] for x in table}
    values = rename_old(table, values)
    if set(values) != names:
        raise ValueError("fields missing or unknown: %s" % sorted(set(values) ^ names))
    for off, t, n, name, _ in table:
        v = values[name]
        if t.endswith("s"):
            b = v.encode("latin1")
            if len(b) != int(t[:-1]):
                raise ValueError("%s must be exactly %s characters" % (name, t[:-1]))
            struct.pack_into("<" + t, img, base + off, b)
            continue
        v = v if isinstance(v, list) else [v]
        if len(v) != n:
            raise ValueError("%s needs %d values, got %d" % (name, n, len(v)))
        try:
            struct.pack_into("<%d%s" % (n, t), img, base + off, *v)
        except struct.error as e:
            raise ValueError("%s: value does not fit (%s)" % (name, e))


# parser ----------------------------------------------------------------------------------------
TILE = 30 * 65 + 2                              # 30 rows of 40 cells of 13 bits
GRID = {47 * 32 * 28 // 8 + 2: 28, 47 * 32 * 25 // 8 + 2: 25}     # size -> bits per grid point
LINES = {0x9A: "guide_lines", 0x82: "guide_lines", 0x66: "guide_lines", 0x24: "short_lines", 0x22: "short_lines"}
# region 3 is a directory: runs of records in this order. All but the first
# start with a u32 flash offset and a u16 length (without CRC16).
DIRECTORY = [(0x58, "view_definitions"), (0x30, "correction_grid_directory"), (0x1C, "ground_grid_directory"),
             (0x28, "ground_grid_directory_2"), (0x0C, "tile_map_directory"), (0x14, "test_grid_directory"),
             (0x08, "firmware_list_directory"),
             (0x18, "bitmap_directory"), (0x08, "picture_directory"), (0x0C, "picture_directory_2"),
             (0x08, "register_directory")]
RUNS = {n for _, n in DIRECTORY}
STATUS = {"line_header": I, "guide_lines": K, "short_lines": K, "tile_map": K, "picture": K, "correction_grid": K,
          "ground_grid": K, "registers": I, "display_setup": I, "visible_road": I, "curve_block": X, "icon": K, "block": X, "raw": X,
          "fill": "empty", "checksum": K, "outer_checksum": K, "project_code": K, "car": K, "header": K}
STATUS.update({n: I for n in RUNS})


# View definition: named links to the other directories (stored as 80 hex + record number, 0 = none).
VIEW_LINKS = {0x07: "correction_grid", 0x08: "ground_grid", 0x09: "ground_grid_2", 0x0A: "tile_map", 0x0B: "test_grid",
              0x19: "bitmap_1", 0x1A: "bitmap_2", 0x1B: "bitmap_3", 0x1C: "bitmap_4", 0x1D: "bitmap_5",
              0x1E: "bitmap_6", 0x1F: "bitmap_7", 0x20: "picture", 0x29: "picture_2_a", 0x2A: "picture_2_b",
              0x2B: "picture_2_c", 0x2C: "picture_2_d", 0x2D: "picture_2_e",
              0x50: "register_list_group_0", 0x51: "register_list_group_1", 0x52: "register_list_group_2",
              0x53: "register_list_group_3", 0x54: "register_list_group_4"}
OLD_VIEW_LINKS = {0x04: "other_1_cand", 0x25: "other_2_cand", 0x19: "bitmap_1_cand", 0x1A: "bitmap_2_cand",
                  0x1D: "bitmap_5_cand"}         # names in older folders
# Two lists of numbers of 4 bits each: which layer lies where (always a full set, 0 to 8 and 1 to 6).
VIEW_ORDERS = {0x0C: ("layer_order_1", 6), 0x12: ("layer_order_2", 4)}
# Other view values with a proven reader: position, bytes, name. The masks have one bit per item.
VIEW_VALUES = [(0x00, 2, "picture_unit_mode"), (0x02, 1, "picture_family"), (0x16, 1, "bitmaps_kept_during_change"),
               (0x25, 1, "layer_change_mode"), (0x2E, 1, "bitmaps_on_after_change"), (0x48, 4, "line_table_2_offset"),
               (0x4C, 4, "drawing_elements_kept"), (0x05, 1, "fade_step"), (0x06, 1, "fade_pictures_per_step"), (0x55, 1, "no_test_grid_check")]
# Last values of the display setup: how many records each directory has. The register directory is the
# sum of its five groups.
COUNTS = ["correction_grid_directory", "ground_grid_directory", "ground_grid_directory_2", "tile_map_directory",
          "test_grid_directory", "firmware_list_directory", "second_list_directory", "third_list_directory",
          "bitmap_directory", "picture_directory", "picture_directory_2", "register_group_0", "register_group_1",
          "register_group_2", "register_group_3", "register_group_4", "not_used"]
# Field maps of the directory records and the display setup: start, end, name, status. Bytes without an
# entry are read by no program in the camera update.
WHERE = [(0, 4, "flash offset", K), (4, 6, "length", K)]
LAST = "last column and last row of the grid"


def list_links(p, *names):
    """Links of a grid to register lists that run together with it."""
    return [(p + i, p + i + 1, "link to " + n, K) for i, n in enumerate(names or ("the firmware list", "a second list", "a third list"))]


FIELDS = {
    "view_definitions":
        [(p, p + 1, "link to " + n, K) for p, n in VIEW_LINKS.items()]
        + [(p, p + n, name + ", registers " + ("3F34-3F39" if p == 0x0C else "3F3A-3F3D"), R) for p, (name, n) in VIEW_ORDERS.items()]
        + [(0x00, 2, "mode of the picture unit, register 3C22", R),
           (0x02, 3, "picture family: same number = quick change, 0 = always a full change", K),
           (0x16, 0x17, "bitmaps that stay on during the change", K),
           (0x25, 0x26, "80 = full layer change in steps, else mask of the pictures 2 that stay on", K),
           (0x26, 0x27, "pictures bent by ground grid 2", K), (0x2E, 0x2F, "bitmaps that are on after the change", K),
           (0x44, 0x48, "line table offset", K), (0x48, 0x4C, "second line table offset, 0 = none", K),
           (0x4C, 0x50, "drawing elements that stay on, one bit each", K),
           (0x55, 0x56, "01 = the test grid is not checked", K),
           (0x04, 0x05, "always 80", N), (0x05, 0x06, "fade to this view: step per time, 80 = at once (fading is switched off in the firmware)", U),
           (0x06, 0x07, "fade to this view: pictures per step (fading is switched off in the firmware)", U),
           (0x21, 0x25, "fade of the picture: opacity at the start, at the end (0 to F), step, pictures per step (switched off)", U),
           (0x18, 0x19, "always 48, stands before the links of the bitmaps", N),
           (0x28, 0x29, "always 48, stands before the links of the pictures 2", N)],
    "correction_grid_directory": WHERE + [
        (6, 10, "picture area 1364 x 994, registers 3C3A 3C3C", R), (10, 12, LAST, K),
        (12, 24, "six values of the picture unit, registers 3C42-3C4C", R)] + list_links(24)[:2]
        + [(28, 44, "eight values of the picture unit, registers 3DA6-3DB4", R), (44, 45, "link to a third list", K)],
    "ground_grid_directory": WHERE + [(6, 8, LAST, K), (8, 12, "step per grid point, registers 3C5A 3C5C", R),
                                      (12, 20, "four values of the picture unit, registers 3C4E-3C54", R)] + list_links(20),
    "ground_grid_directory_2": WHERE + [(6, 8, LAST, K), (8, 20, "same values as in the first ground grid directory, the firmware has no loader for this grid", U)]
        + [(20, 21, "link to the firmware list, not loaded", U), (26, 38, "six values as in the lens correction, not loaded", U)],
    "tile_map_directory": WHERE + list_links(6)[:2],
    "test_grid_directory": WHERE + [(6, 10, "picture area 723 x 476, registers 3C5E 3C60", R),
                                    (10, 14, "columns and rows: points = (2 * a + 1) * (2 * b + 1)", K),
                                    (14, 15, "value of the picture unit, register 3C66", R),
                                    (15, 16, "link to the firmware list, also picks the grid mode", K)],
    "firmware_list_directory": WHERE,
    "bitmap_directory": WHERE + [(6, 7, "first colour", K),
                                 (8, 10, "control word: bits per pixel, first colour, register 43A2", K),
                                 (10, 18, "x, y, width, height", K), (18, 20, "last value, register 43AC", R)],
    "picture_directory": WHERE,
    "picture_directory_2": WHERE + [(6, 10, "x and y of the layer", K)],
    "register_directory": WHERE,
    "visible_road": [(0, 4, "number of points", K), (4, 0x204, "edge of the visible road in mm, 64 points", K),
                     (0x404, 0x454, "settings of the calculated lines", I)],
    "display_setup": [(0x00, 6, "register list of the chip program at power on: flash offset, length", K),
                      (0x08, 24, "program 1: flash offset, length, load address, start address", K),
                      (0x18, 0x1C, "program 1: start of its data in the flash", K),
                      (0x20, 0x21, "program 1: load setting", K),
                      (0x23, 0x24, "01 = calibration data is used", K), (0x24, 0x25, "view during the calibration steps", K),
                      (0x25, 0x34, "view at power on for each result of the calibration, 1 to 15", K),
                      (0x34, 0x44, "program 2: flash offset, length, load address, start address", K),
                      (0x44, 0x48, "program 2: start of its data in the flash", K),
                      (0x4C, 0x4D, "program 2: load setting", K),
                      (0x50, 0x54, "view shown on a fault, four fault groups", K),
                      (0x54, 0x58, "which faults belong to each group, one bit each", K),
                      (0x58, 0x5E, "extra register list, empty in the camera: flash offset, length", K),
                      (0x60, 0x66, "start contents of the chip memory: flash offset, length", K),
                      (0x66, 0x8A, "number of views and of records in each directory", K)],
}
FIELDS["line_header"] = [
    (0, 1, "number of tables", K), (1, 2, "wheel angle steps per table + 1", K), (2, 3, "which pairs of curves are in a record", K),
    (3, 5, "which crossbars are in a record, two groups", K), (5, 13, "place in the table for a wheel angle signal of 10, 20 .. 80 (hex)", K),
    (13, 14, "steps per table as power of 2", K), (14, 15, "steps in between, as power of 2", K),
    (15, 16, "largest wheel angle in degrees", K)]

# Register lists. A list is read in pieces of 256 bytes and every piece has its own end mark. Addresses
# below 3000 are the memory of the picture chip, 3000 and up its registers. All values are bytes.
# Memory: first address, last address, name, status.
MEMORY = [
    (0x61, 0x61, "exposure control: setting without a reader in the update", I),
    (0x7A, 0x7A, "exposure control: margin before the exposure time leaves a full lamp flicker period", K),
    (0xA2, 0xA2, "exposure control: basic gain, 40 = 1", K),
    (0xB0, 0xB1, "exposure control: setting without a reader in the update", I),
    (0x230, 0x230, "white balance: switches", K), (0x24B, 0x250, "white balance: limits of a neutral colour in good light", K),
    (0x251, 0x256, "white balance: limits of a neutral colour, end values", K), (0x257, 0x25C, "white balance: slopes between the limits", K),
    (0x25E, 0x268, "white balance: light level where the limits start to move", K),
    (0x26A, 0x26B, "white balance: brightness limits in good light", K), (0x26C, 0x26D, "white balance: brightness limits, end values", K),
    (0x26E, 0x26F, "white balance: slopes of the brightness limits", K), (0x270, 0x271, "white balance: light level where they start to move", K),
    (0x272, 0x277, "white balance: smallest and largest gain of the three colours, unit 2", K),
    (0x28A, 0x28A, "white balance: gain of the strongest colour", K), (0x2D5, 0x2D6, "picture improvement: two switches", I),
    (0x2D9, 0x2DA, "picture improvement A: two values at low gain", K), (0x2DB, 0x2DC, "picture improvement A: two values at high gain", K),
    (0x32C, 0x331, "picture improvement B: three values, each at low and high gain", K),
    (0x33E, 0x33F, "picture improvement B: low and high gain", K), (0x340, 0x341, "picture improvement B: gain for switch off and on", K),
    (0x387, 0x387, "tone curve: strength at low gain", K), (0x3A0, 0x3BF, "tone curve: 32 points", K),
    (0x478, 0x48F, "exposure: cells that are measured, 16 x 12 bits", K), (0x4A0, 0x4FF, "exposure: weight of each cell, 16 x 12 numbers of 4 bits", K),
    (0x540, 0x540, "brightness curve: 0 = off, 1 or 2 = on", K), (0x541, 0x541, "brightness curve: setting without a reader in the update", I),
    # input steps 16 x 1, 8 x 2, 8 x 4 of 64, output 0 to 4095: only then the slope has no jumps
    (0x542, 0x581, "brightness curve: 32 output values, 12 bits", K)]
# Drawing elements (rectangles and marks over the picture) in the order of their bit in the view: address.
ELEMENTS = [0x4134, 0x4144, 0x4154, 0x4164, 0x4174, 0x4184, 0x41A4, 0x41B4, 0x41C4, 0x41D4, 0x4052, 0x4064, 0x4076, 0x4086,
            0x40A6, 0x40B8, 0x40CA, 0x40DA, 0x40EA, 0x40FA, 0x410A, 0x411A, 0x3F3E, 0x3FD0, 0x4228, 0x4234, None, None, 0x42B0, 0x42F4]


def register_name(a, n=1):
    """What a write of n bytes to address a sets."""
    for first, last, name, st in MEMORY:
        if first <= a <= last:
            return name, st
    if a < 0x3000:
        return "chip memory", I
    if 0x3F34 <= a <= 0x3F3D:
        return "layer order", R
    if a in (0x437C, 0x437D):
        return "pictures bent by ground grid 2, one bit each", K
    if 0x41E4 <= a < 0x4228 or 0x4338 <= a < 0x437C or 0x43F6 <= a < 0x4422:
        return "colours of the drawing elements", R
    base = max((q for q in ELEMENTS if q and q <= a), default=0)
    if base and a - base < 0x44:
        name = "drawing element %d" % ELEMENTS.index(base)
        return (name + ": control word, bit 0 = on", K) if a == base and n <= 2 else (name + ": place, size, settings", R)
    return "picture chip register", R


def register_items(b):
    """Splits a register list (without its CRC16) into start, end, address, data. Address None = other parts."""
    for piece in range(0, len(b), 256):
        p, end = piece, min(piece + 256, len(b))
        while p + 2 <= end:
            a = b[p] | b[p + 1] << 8
            if a == 0xFF55 and p + 6 <= end:
                n = b[p + 2] | b[p + 3] << 8
                if p + 6 + n > end:
                    break
                yield p, p + 6 + n, b[p + 4] | b[p + 5] << 8, b[p + 6:p + 6 + n]
                p += 6 + n
            elif a == 0xFFA5 and p + 3 <= end:
                yield p, p + 3, "wait", b[p + 2:p + 3]
                p += 3
            elif a == 0xFFAA:
                yield p, p + 2, "end", b""
                p += 2
                break
            elif a >> 8 < 0x5A and p + 3 <= end:
                yield p, p + 3, a, b[p + 2:p + 3]
                p += 3
            else:
                break
        if p < end:                              # each piece has its own CRC16 as its last two bytes
            own = end - p >= 2 and crc16(b[piece:end - 2]) == b[end - 2] | b[end - 1] << 8
            if p < end - 2 * own:
                yield p, end - 2 * own, "raw", b[p:end - 2 * own]
            if own:
                yield end - 2, end, "crc", b""


def field_map(kind, size):
    """Gives every byte of one record a name and a status, without gaps."""
    p = 0
    for a, b, name, st in sorted(FIELDS[kind]) + [(size - 2, size, "CRC16", K)]:
        assert a >= p, "overlap in the fields of " + kind
        if a > p:
            yield p, a, "not read", U
        yield a, b, name, st
        p = b


ICONS = {940: (50, 3), 1802: (60, 4)}            # size with CRC16 -> pixels per side, bits per pixel


def bitmap_decode(b):
    """Pixels without packing: width * height * bits per pixel fits the length of all records."""
    w = struct.unpack("<IH2BBB4HI", b)
    return {"flash_offset": "%05X" % w[0], "length": w[1], "x": w[6], "y": w[7], "width": w[8], "height": w[9],
            "bits_per_pixel": (w[4] >> 4) + 2, "first_colour": w[2], "settings": [w[3], w[4] & 15, w[5], w[10]]}


def bitmap_encode(d):
    a, f, c, e = d["settings"]
    return struct.pack("<IH2BBB4HI", int(d["flash_offset"], 16), d["length"], d["first_colour"], a,
                       d["bits_per_pixel"] - 2 << 4 | f, c, d["x"], d["y"], d["width"], d["height"], e)


def view_decode(b):
    d = {"line_table_offset": "%05X" % int.from_bytes(b[0x44:0x48], "little")}
    rest = bytearray(b)
    rest[0x44:0x48] = bytes(4)
    for pos, n, name in VIEW_VALUES:
        d[name] = "%0*X" % (2 * n, int.from_bytes(b[pos:pos + n], "little"))
        rest[pos:pos + n] = bytes(n)
    for pos, name in VIEW_LINKS.items():
        if b[pos] and not b[pos] & 0x80:
            continue                             # not a link: stays visible in "settings"
        d[name] = b[pos] & 0x7F if b[pos] else None
        rest[pos] = 0
    for pos, (name, n) in VIEW_ORDERS.items():
        d[name] = [q for x in b[pos:pos + n] for q in (x & 15, x >> 4)]
        rest[pos:pos + n] = bytes(n)
    d["pictures_bent_by_ground_grid_2"] = [n for i, n in enumerate("abcdefgh") if rest[0x26] >> i & 1]
    rest[0x26] = 0
    d["settings"] = rest.hex()
    return d


def view_encode(d):
    d = {k.replace("icon_", "bitmap_"): v for k, v in d.items()}      # names in older folders
    b = bytearray.fromhex(d["settings"])
    if "pictures_bent_by_ground_grid_2" in d:            # older folders keep it in "settings"
        bent = d["pictures_bent_by_ground_grid_2"]
        if not set(bent) <= set("abcdefgh") or len(set(bent)) != len(bent):
            raise ValueError("pictures_bent_by_ground_grid_2: letters a to e, each once")
        b[0x26] = sum(1 << "abcdefgh".index(n) for n in bent)
    b[0x44:0x48] = int(d["line_table_offset"], 16).to_bytes(4, "little")
    for pos, n, name in VIEW_VALUES:
        if name in d:                            # older folders keep it in "settings"
            v = int(d[name], 16)
            if v >> 8 * n:
                raise ValueError("view %s: at most %d hex digits" % (name, 2 * n))
            b[pos:pos + n] = v.to_bytes(n, "little")
    for pos, (name, n) in VIEW_ORDERS.items():
        v = d[name]
        if len(v) not in (2 * n, 12) or not all(0 <= q < 16 for q in v):      # older folders: always 12
            raise ValueError("view %s: %d numbers of 0 to 15" % (name, 2 * n))
        b[pos:pos + len(v) // 2] = bytes(v[i] | v[i + 1] << 4 for i in range(0, len(v), 2))
    for pos, name in [*VIEW_LINKS.items(), *OLD_VIEW_LINKS.items()]:
        if d.get(name) is not None:
            if not 0 <= d[name] < 0x80:
                raise ValueError("view link %s must be 0 to 127" % name)
            b[pos] = 0x80 | d[name]
    return bytes(b)


def registers_end(im, p, end):
    img, q = im.data, p
    while q + 4 <= end:
        w = img[q:q + 2]
        if w == b"\x55\xff":
            q += 6 + (img[q + 2] | img[q + 3] << 8)
        elif w == b"\xaa\xff":                   # end mark, sometimes padded or repeated
            for e in (q + 4, q + 5, q + 6):
                if q > p and e <= end and im.ok(p, e):
                    return e
            if img[q + 2]:
                return 0
            q += 3
        elif w[1] < 0x50:                        # register addresses seen are 00xx to 42xx
            q += 3
        else:
            return 0
    return 0


def is_picture(img, p):
    return img[p + 5] & 0xF0 == 0xF0 and img[p + 6:p + 9] == b"\xff\xff\x0f"


def picture_end(im, p, end):
    img = im.data
    n = img[p] | img[p + 1] << 8
    if n < 10 or not is_picture(img, p):
        return 0
    e = p + (n + 3) // 4 * 4 + 2
    return e if e <= end and im.ok(p, e) else 0


def directory(im):
    """Record runs of region 3, and the blocks they point to: start -> (end, kind)."""
    img, base = im.data, HEAD + 0x20000
    runs, blocks, p = [], {}, base + 0x90

    def count(p, z):
        n = 0
        while im.ok(p + n * z, p + n * z + z) and img[p + n * z:p + n * z + z] != b"\xff" * z:
            n += 1
        return n

    for i, (z, name) in enumerate(DIRECTORY):
        n = count(p, z)
        # a run can end one record too late by chance: then nothing valid follows
        if n > 1 and i + 1 < len(DIRECTORY) and not any(count(p + n * z, y) for y, _ in DIRECTORY[i + 1:]) \
                and any(count(p + n * z - z, y) > 1 for y, _ in DIRECTORY[i + 1:]):
            n -= 1
        if not n:
            continue
        runs.append((p, p + n * z, name, z))
        if "directory" in name:
            for k in range(n):
                off, size = struct.unpack_from("<IH", img, p + k * z)
                s, e = HEAD + off, HEAD + off + size + 2
                if off < 0x200 or not size or e > base or not im.ok(s, e):
                    continue
                if b"\x10\x20\x30\x40\x40" in img[s:s + 10]:
                    continue                     # line tables: parse() reads the records inside
                if e - s in GRID:
                    kind = "correction_grid" if GRID[e - s] == 28 else "ground_grid"
                elif e - s == TILE:
                    kind = "tile_map"
                elif name == "register_directory":
                    kind = "registers"
                else:
                    kind = "picture" if is_picture(img, s) else "icon" if e - s in ICONS else "block"
                blocks[s] = (e, kind)
        p += n * z
    return runs, blocks


def parse(img):
    """List of (start, end, kind, record size) that covers every byte once."""
    out, raw, im = [], [], Image(img)

    def add(s, e, kind, size=0):
        if raw:
            r0, r1 = raw[0], s
            raw.clear()
            while r0 < r1:                       # split unknown data and FF filler
                m = re.compile(rb"\xff{16,}").search(img, r0, r1) or re.compile(rb"\xff+$").search(img, r0, r1)
                a, b = m.span() if m else (r1, r1)
                if a > r0:
                    out.append((r0, a, "raw", 0))
                if b > a:
                    out.append((a, b, "fill", 0))
                r0 = b
        if e > s:
            out.append((s, e, kind, size))

    A = HEAD
    runs, blocks = directory(im)
    blocks[A + 0x200] = (A + 0x1692, "correction_grid")
    for off, size in ((0x25000, 0x456), (0x25000, 0x53A)):
        if im.ok(A + off, A + off + size) and img[A + off:A + off + 16] != b"\xff" * 16:
            blocks[A + off] = (A + off + size, "visible_road" if size == 0x456 else "curve_block")
    for s, e, name, z in runs:
        blocks[s] = (e, name, z)
    blocks[A + 0x20004] = (A + 0x20090, "display_setup")
    add(0, HEAD, "header")
    add(A, A + 0x1E2, "car")
    for lo, hi in ((A + 0x1E2, A + 0xFFF0), (A + 0x10000, A + 0x1FFF0), (A + 0x20000, A + 0x2FFF0)):
        marks = sorted(s for s in blocks if lo <= s < hi)
        p, group, group_kind = lo, None, None    # start of the blocks one outer checksum covers
        while p < hi:
            if p in blocks:
                e, kind = blocks[p][:2]
                add(p, e, kind, blocks[p][2] if len(blocks[p]) > 2 else 0)
                if kind == "registers":
                    group, group_kind = (group if group_kind == kind and group is not None else p), kind
                else:
                    group = None
                p = e
                continue
            if group is not None and im.ok(group, p + 2) and not raw:
                add(p, p + 2, "outer_checksum", group)
                p, group = p + 2, None
                continue
            while marks and marks[0] <= p:
                marks.pop(0)
            top = marks[0] if marks else hi      # nothing may run into a block of the directory
            z = next((z for z in LINES if p + 2 * z <= top and img[p:p + z - 2] == b"\xff" * (z - 2)
                      and img[p + z - 2:p + z] != b"\xff\xff" and im.ok(p, p + z) and im.ok(p + z, p + 2 * z)), 0)
            if img[p:p + 32] == b"\xff" * 32 and not z:      # z: line table with only unused records
                raw or raw.append(p)
                group = None
                m = re.compile(rb"[^\xff]").search(img, p, top)
                p = m.start() if m else top
                continue
            if b"\x10\x20\x30\x40\x40" in img[p:p + 10] and im.ok(p, p + 0x14):
                add(p, p + 0x14, "line_header")
                group, group_kind = p, "lines"
                p += 0x14
                continue
            e = picture_end(im, p, top)
            if e:
                add(p, e, "picture"); p, group = e, None; continue
            e = registers_end(im, p, top)
            if e:
                add(p, e, "registers")
                group, group_kind = (group if group_kind == "registers" and group is not None else p), "registers"
                p = e
                continue
            for z in LINES:
                if p + 2 * z <= top and im.ok(p, p + z) and im.ok(p + z, p + 2 * z):
                    e = p + 2 * z
                    while e + z <= top and im.ok(e, e + z):
                        e += z
                    add(p, e, LINES[z], z); p = e
                    break
            else:
                raw or raw.append(p)
                group = None
                p += 1
        add(hi, hi, "")
        if hi != A + 0x2FFF0:
            add(hi, hi + 2, "checksum")
            add(hi + 2, hi + 16, "fill")
    add(A + 0x2FFF0, A + AREA, "project_code")
    return out


# Pictures ----------------------------------------------------------------------------------------
# Bits, lowest first. Block: 8 zero bits, number of runs (8), per run colour (4), width w (3), length (9) of the
# first row. Then one entry per further row: each run with w > 0 has w + 1 bits, the signed difference to the first
# row; "only the top bit set" means 0, so 8 zero bits always start the next block. 0 runs = end of the picture.
def picture_rows(v, size):
    """Bit stream -> rows of (colour, length)."""
    p, out = 0, []
    while True:
        if v >> p & 0xFF:
            raise ValueError("block does not start with 8 zero bits")
        n, p = v >> p + 8 & 0xFF, p + 16
        if not n:
            return out
        first = [v >> p + 16 * i & 0xFFFF for i in range(n)]
        p += 16 * n
        if p > size:
            raise ValueError("picture data ends too early")
        runs = [(q & 15, q >> 4 & 7, q >> 7) for q in first]
        out.append([(c, l) for c, _, l in runs])
        if not any(w for _, w, _ in runs):
            continue
        while v >> p & 0xFF:
            row = []
            for c, w, l in runs:
                if w:
                    q = v >> p & (2 << w) - 1
                    p += w + 1
                    l += 0 if q == 1 << w else q - (2 << w) if q >> w else q
                row.append((c, l))
            out.append(row)


def picture_bits(rows_):
    """Rows of (colour, length) -> (bit stream, number of bits before the end mark)."""
    v = p = k = 0
    while k < len(rows_):
        first, e = rows_[k], k + 1
        while e < len(rows_) and len(rows_[e]) == len(first) and all(
                a == c and abs(l - m) < 128 for (a, l), (c, m) in zip(rows_[e], first)):
            e += 1
        diff = [[l - m for (_, l), (_, m) in zip(row, first)] for row in rows_[k + 1:e]]
        width = [max([abs(q[i]).bit_length() for q in diff], default=0) for i in range(len(first))]
        if not any(width):
            width[0] = 1
        v |= len(first) << p + 8
        p += 16
        for (c, l), w in zip(first, width):
            v |= (c | w << 4 | l << 7) << p
            p += 16
        for q in diff:
            for d, w in zip(q, width):
                if w:
                    v |= (d & (2 << w) - 1 or 1 << w) << p
                    p += w + 1
        k = e
    return v, p


def shape_rows(d):
    out = []
    for i, line in enumerate(d["shape"]):
        row = [tuple(int(x) for x in q.split(":")) for q in line.split()]
        if not 1 <= len(row) <= 255 or any(not (0 <= c < len(d["palette"]) and 1 <= l <= 511) for c, l in row):
            raise ValueError("picture at %s, row %d: 1 to 255 runs colour:length, colour below %d, length 1 to 511" % (
                d["offset"], i, len(d["palette"])))
        out.append(row)
    return out


def shown_colour(c):
    """Palette text "#bbggrr" -> R, G, B bytes. The camera stores blue first: only so the line next to the car is red."""
    return bytes.fromhex(c[1:])[::-1]


def png_write(path, d):
    """Colour numbers and palette of a picture as PNG. Outside the stored rows = transparent."""
    pal = [shown_colour(c) + bytes([o * 17]) for c, o in d["palette"]]
    clear = 0 if pal[0][3] == 0 else len(pal)
    pal += [bytes(4)] * (clear == len(pal))
    data = [b"".join(bytes([c]) * l for c, l in row) for row in shape_rows(d)]
    w = max(map(len, data), default=0)
    if not w:
        return False
    raw = b"".join(b"\0" + q.ljust(w, bytes([clear])) for q in data)
    chunk = lambda n, b: struct.pack(">I", len(b)) + n + b + struct.pack(">I", zlib.crc32(n + b))
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, len(data), 8, 3, 0, 0, 0))
                + chunk(b"PLTE", b"".join(q[:3] for q in pal)) + chunk(b"tRNS", bytes(q[3] for q in pal))
                + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))
    return True


def png_read(path):
    """PNG -> rows of (r, g, b, alpha). 8 bit RGB or RGBA, or a palette, not interlaced."""
    b, p, part = open(path, "rb").read(), 8, {}
    while p + 8 <= len(b):
        n = struct.unpack_from(">I", b, p)[0]
        part[b[p + 4:p + 8]] = part.get(b[p + 4:p + 8], b"") + b[p + 8:p + 8 + n]
        p += n + 12
    if b[:4] != b"\x89PNG" or b"IHDR" not in part:
        raise ValueError("%s: not a PNG" % path)
    w, h, depth, kind, _, _, lace = struct.unpack(">IIBBBBB", part[b"IHDR"])
    if lace or kind not in (2, 3, 6) or kind != 3 and depth != 8 or w * h > 4 << 20:
        raise ValueError("%s: save it as 8 bit RGB, RGBA or palette PNG, not interlaced" % path)
    n = {2: 3, 3: 1, 6: 4}[kind]
    line, step = (w * n * depth + 7) // 8, max(1, n * depth // 8)
    raw, old, out = zlib.decompress(part[b"IDAT"]), bytes(line), []
    pal, alpha = part.get(b"PLTE", b""), part.get(b"tRNS", b"")
    for y in range(h):
        f, q = raw[y * (line + 1)], bytearray(raw[y * (line + 1) + 1:(y + 1) * (line + 1)])
        for i in range(line) if f else ():
            a, u, c = q[i - step] if i >= step else 0, old[i], old[i - step] if i >= step else 0
            near = min((abs(u - c), 0, a), (abs(a - c), 1, u), (abs(a + u - 2 * c), 2, c))[2]
            q[i] = q[i] + (0, a, u, (a + u) // 2, near)[f] & 255
        old = bytes(q)
        if kind == 3:
            ix = [q[x * depth // 8] >> 8 - depth - x * depth % 8 & (1 << depth) - 1 for x in range(w)]
            out.append([(*pal[3 * i:3 * i + 3], alpha[i] if i < len(alpha) else 255) for i in ix])
        else:
            out.append([(*q[n * x:n * x + 3], q[n * x + 3] if n == 4 else 255) for x in range(w)])
    return out


def picture_from_png(d, path):
    """New shape for picture d if the PNG shows something else than d does now."""
    keys = [(*shown_colour(c), o) for c, o in d["palette"]]
    clear, rows_ = next((i for i, q in enumerate(keys) if q[3] == 0), None), []
    for y, line in enumerate(png_read(path)):
        row = []
        for x, (r, g, b, a) in enumerate(line):
            q = (r, g, b, (a + 8) // 17)
            c = clear if q[3] == 0 else keys.index(q) if q in keys else None
            if c is None and q[3] == 0:
                c = -1
            if c is None:
                raise ValueError("%s: x %d y %d has colour #%02x%02x%02x opacity %d, not in the palette of this picture" % (path, x, y, *q))
            if row and row[-1][0] == c and row[-1][1] < 511:
                row[-1][1] += 1
            else:
                row.append([c, 1])
        while row and row[-1][0] in (clear, -1):
            row.pop()
        if any(c == -1 for c, _ in row) or not row and clear is None:
            raise ValueError("%s: row %d has transparent pixels, but this picture has no transparent colour" % (path, y))
        rows_.append(row or [[clear, 1]])

    same = [clear if q[3] == 0 else keys.index(q) for q in keys]  # a palette may hold one colour twice

    def pixels(rs):
        return [b"".join(bytes([same[c]]) * l for c, l in q).rstrip(b"" if clear is None else bytes([clear])) for q in rs]

    if pixels(rows_) == pixels(shape_rows(d)):
        return False
    d["shape"] = [" ".join("%d:%d" % tuple(q) for q in row) for row in rows_]
    return True


# JSON <-> image ----------------------------------------------------------------------------------
def words(b, t="h"):
    return list(struct.unpack("<%d%s" % (len(b) // struct.calcsize(t), t), b))


def decode(img, s, e, kind, z):
    b = img[s:e]
    if kind == "header":
        return {"fields": struct_read(img, 0, HEADER), "rest": img[0x260:0x3F0].hex(), "end": img[0x3F4:0x400].hex()}
    if kind == "car":
        return {"fields": struct_read(img, HEAD, CAR)}
    if kind in ("guide_lines", "short_lines"):
        recs = [b[i:i + z - 2] for i in range(0, len(b), z)]
        extra = (z - 2) % 4 // 2
        return {"record_size": z, "records": [
            ({"flag": words(r[:2])[0]} if extra else {}) |
            {"xy": [] if r == b"\xff" * len(r) else words(r[2 * extra:])} for r in recs]}
    if kind == "tile_map":
        rows = []
        for r in range(30):
            v = int.from_bytes(b[r * 65:r * 65 + 65], "little")
            cells = [v >> 13 * c & 0x1FFF for c in range(40)]
            rows.append([None if q == 0x1FFF else [q >> 6, q & 63] for q in cells])
        return {"rows": rows}
    if kind in ("correction_grid", "ground_grid"):
        yb, xb = (14, 14) if kind == "correction_grid" else (12, 13)
        v = int.from_bytes(b[:-2], "little")
        pts = [v >> (yb + xb) * i & (1 << yb + xb) - 1 for i in range(47 * 32)]
        return {"rows": [[[q >> yb, q & (1 << yb) - 1] for q in pts[r * 47:r * 47 + 47]] for r in range(32)]}
    if kind == "picture":
        n = b[0] | b[1] << 8
        wh = int.from_bytes(b[2:5], "little")
        v = int.from_bytes(b[5:-2], "little")
        c = (v & 15) + 1                         # colours: B, G, R bytes and 4 bits of opacity
        if 4 + 28 * c > (len(b) - 7) * 8:
            return {"x": wh & 0xFFF, "y": wh >> 12, "length": n, "data": b[5:-2].hex()}
        pal = [v >> 4 + 28 * i & 0xFFFFFFF for i in range(c)]
        size = (len(b) - 7) * 8 - 4 - 28 * c
        d = {"x": wh & 0xFFF, "y": wh >> 12, "length": n,
             "palette": [["#" + (q & 0xFFFFFF).to_bytes(3, "little").hex(), q >> 24] for q in pal]}
        v >>= 4 + 28 * c
        try:                                     # one text per row: colour:length colour:length ...
            rows_ = picture_rows(v, size)
            if picture_bits(rows_)[0] == v:
                return d | {"shape": [" ".join("%d:%d" % q for q in row) for row in rows_]}
        except ValueError:
            pass
        return d | {"bits": "".join("%x" % (v >> 4 * i & 15) for i in range(size // 4))}
    if kind == "registers":                      # address, data, meaning (the meaning is only for reading)
        items = []
        for p, q, a, data in register_items(b[:-2]):
            if isinstance(a, str):
                items.append([a, data.hex()] if data else [a])
            elif q - p == 3:
                items.append(["%04X" % a, "%02X" % data[0], register_name(a)[0]])
            else:
                items.append(["burst", "%04X" % a, data.hex(), register_name(a, len(data))[0]])
        return {"writes": items}
    if kind == "line_header":
        return {"data": b[:-2].hex()} | ({} if not b[13] else {
            "tables": b[0], "steps_per_table": b[1] - 1, "largest_wheel_angle_deg": b[15]})
    if kind == "visible_road":                   # the picture's edge below the horizon, as points on the road
        v = words(b[4:0x204], "f")
        return {"points": words(b[:4], "I")[0], "edge_mm": [v[i:i + 2] for i in range(0, 128, 2)],
                "work_area": words(b[0x204:0x404], "f"), "picture_area_corners_cells": words(b[0x404:0x424], "i"),
                "scales": words(b[0x424:0x438], "f"), "limits_px": words(b[0x438:0x448], "i"),
                "last_scale": words(b[0x448:0x44C], "f")[0], "line_settings": words(b[0x44C:-2], "i")}
    if kind == "curve_block":                    # 241 points = -30 to 30 in quarter steps, unit 1/32 pixel
        return {"arc": [list(q) for q in struct.iter_unpack("<HH", b[:964])], "arc_top_px": words(b[964:972], "f"),
                "flags": words(b[972:980], "i"), "values": [
            f if 1e-4 < abs(f) < 1e7 else struct.unpack("<i", q)[0]
            for q in (b[i:i + 4] for i in range(980, len(b) - 2, 4)) for f in [float("%.9g" % struct.unpack("<f", q)[0])]]}
    if kind == "icon":
        n, bits = ICONS[len(b)]
        v = int.from_bytes(b[:-2], "little")
        return {"pixels": ["".join("%x" % (v >> bits * (n * y + x) & (1 << bits) - 1) for x in range(n)) for y in range(n)],
                "spare_bits": v >> bits * n * n}
    if kind == "display_setup":
        c = words(b[0x68:0x8A], "H")
        return {"data": b[:0x68].hex(), "record_counts": dict(zip(COUNTS, c))}
    if kind in RUNS:
        recs = [b[i:i + z - 2] for i in range(0, len(b), z)]
        if kind == "view_definitions":
            return {"record_size": z, "records": [view_decode(x) for x in recs]}
        if kind == "bitmap_directory":
            return {"record_size": z, "records": [bitmap_decode(x) for x in recs]}
        xy = lambda x: dict(zip("xy", words(x[6:10], "H"))) if kind == "picture_directory_2" else {"settings": x[6:].hex()}
        return {"record_size": z, "records": [
            {"flash_offset": "%05X" % words(x[:4], "I")[0], "length": words(x[4:6], "H")[0]} | xy(x) for x in recs]}
    if kind == "outer_checksum":
        return {"covers_from": "%05X" % z}
    if kind in ("block", "line_header"):
        return {"data": b[:-2].hex()}
    if kind == "project_code":
        return {"code": b[:12].decode("latin1")}
    if kind == "raw":
        return {"data": b.hex()}
    if kind == "fill":
        return {} if b == b"\xff" * len(b) else {"data": b.hex()}
    return {}


def with_crc(b):
    return bytes(b) + struct.pack("<H", crc16(b))


def encode(d, img):
    kind = {"tile_pixel_directory": "bitmap_directory", "other_1": "test_grid_directory",
            "other_2": "firmware_list_directory"}.get(d["kind"], d["kind"])      # names in older folders
    s = int(d["offset"], 16)
    size = int(d["size"], 16)
    if kind == "header":
        struct_write(img, 0, HEADER, d["fields"])
        img[0x260:0x3F0] = bytes.fromhex(d["rest"]); img[0x3F4:0x400] = bytes.fromhex(d["end"])
        return                                   # CRC32 is written at the end
    if kind == "car":
        fix_mounting(d["fields"])
        t = bytearray(HEAD + 0x1E0)
        struct_write(t, HEAD, CAR, d["fields"])
        b = with_crc(t[HEAD:])
    elif kind in ("guide_lines", "short_lines"):
        z, b = d["record_size"], b""
        n = (z - 2) // 4 * 2
        for r in d["records"]:
            if not r["xy"]:
                b += with_crc(b"\xff" * (z - 2))
                continue
            if len(r["xy"]) != n:
                raise ValueError("%s at %s: a record needs %d numbers" % (kind, d["offset"], n))
            b += with_crc((struct.pack("<h", r["flag"]) if "flag" in r else b"") + struct.pack("<%dh" % n, *r["xy"]))
    elif kind == "tile_map":
        b = b""
        for row in d["rows"]:
            if len(row) == 52:                   # folder from an older version of this program
                b += sum(v << 10 * c for c, v in enumerate(row)).to_bytes(65, "little")
                continue
            if len(row) != 40 or not all(v is None or 0 <= v[0] < 128 and 0 <= v[1] < 64 for v in row):
                raise ValueError("tile map at %s: 40 cells per row, null or [x, y] in steps of 8 pixels" % d["offset"])
            b += sum((0x1FFF if v is None else v[0] << 6 | v[1]) << 13 * c for c, v in enumerate(row)).to_bytes(65, "little")
        b = with_crc(b)
    elif kind in ("correction_grid", "ground_grid"):
        yb, xb = (14, 14) if kind == "correction_grid" else (12, 13)
        pts = [q for row in d["rows"] for q in row]
        if len(d["rows"]) != 32 or any(len(row) != 47 for row in d["rows"]) \
                or any(not (0 <= x < 1 << xb and 0 <= y < 1 << yb) for x, y in pts):
            raise ValueError("%s at %s: 32 rows of 47 [x, y], x below %d, y below %d" % (kind, d["offset"], 1 << xb, 1 << yb))
        b = with_crc(sum((x << yb | y) << (xb + yb) * i for i, (x, y) in enumerate(pts)).to_bytes(188 * (xb + yb), "little"))
    elif kind == "picture":
        if "palette" in d:
            v, at = len(d["palette"]) - 1, 4
            if v > 15:
                raise ValueError("picture at %s: at most 16 colours" % d["offset"])
            for rgb, opacity in d["palette"]:
                if not re.fullmatch("#[0-9a-fA-F]{6}", rgb) or not 0 <= opacity <= 15:
                    raise ValueError("picture at %s: colour is [\"#bbggrr\", 0 to 15]" % d["offset"])
                v |= (int.from_bytes(bytes.fromhex(rgb[1:]), "little") | opacity << 24) << at
                at += 28
            if "shape" in d:
                bits, used = picture_bits(shape_rows(d))
                need = (at + used) // 8 + 6      # length, position and at least one bit of the end mark
                if need > d["length"]:
                    raise ValueError("picture at %s needs %d bytes now, only %d fit: use fewer or simpler rows" % (d["offset"], need, d["length"]))
                data = (v | bits << at).to_bytes(size - 7, "little")
            else:
                v |= int(d["bits"][::-1] or "0", 16) << at
                data = v.to_bytes((at + 4 * len(d["bits"])) // 8, "little")
        else:
            data = bytes.fromhex(d["data"])
        b = with_crc(struct.pack("<H", d["length"]) + (d["x"] | d["y"] << 12).to_bytes(3, "little") + data)
    elif kind == "registers":
        b = b""
        for w in d["writes"]:
            if w[0] == "burst":
                data = bytes.fromhex(w[2])
                b += b"\x55\xff" + struct.pack("<HH", len(data), int(w[1], 16)) + data
            elif w[0] == "raw":
                b += bytes.fromhex(w[1])
                if not any(x[0] == "crc" for x in d["writes"]):      # older folders: the CRC16 of the piece is part of the filler
                    start = (len(b) - 1) // 256 * 256
                    b = b[:-2] + struct.pack("<H", crc16(b[start:-2]))
            elif w[0] == "crc":
                b += struct.pack("<H", crc16(b[len(b) // 256 * 256:]))
            elif w[0] == "end":
                b += b"\xaa\xff"
            elif w[0] == "wait":
                b += b"\xa5\xff" + bytes.fromhex(w[1])
            else:
                b += struct.pack("<HB", int(w[0], 16), int(w[1], 16))
        b = with_crc(b)
    elif kind in ("visible_road", "slope_table"):        # "slope_table": folder from an older version
        edge = d["slope_and_offset"] if "slope_and_offset" in d else [v for q in d["edge_mm"] for v in q]
        b = with_crc(struct.pack("<I256f8i5f4if2i", d["lines"] if "lines" in d else d["points"], *edge, *d["work_area"],
                                 *d["picture_area_corners_cells"], *d["scales"], *d["limits_px"], d["last_scale"], *d["line_settings"]))
    elif kind == "curve_block":
        head = d["curve"] if "curve" in d else d["arc"]      # "curve": folder from an older version
        b = with_crc(b"".join(struct.pack("<HH", *q) for q in head)
                     + (b"" if "curve" in d else struct.pack("<2f2i", *d["arc_top_px"], *d["flags"]))
                     + b"".join(struct.pack("<f" if isinstance(q, float) else "<i", q) for q in d["values"]))
    elif kind == "icon":
        n, bits = ICONS[size]
        if len(d["pixels"]) != n or any(len(q) != n or any(int(c, 16) >> bits for c in q) for q in d["pixels"]):
            raise ValueError("icon at %s: %d rows of %d digits, each below %d" % (d["offset"], n, n, 1 << bits))
        v = sum(int(c, 16) << bits * i for i, c in enumerate("".join(d["pixels"])))
        b = with_crc((v | d["spare_bits"] << bits * n * n).to_bytes(size - 2, "little"))
    elif kind == "display_setup":
        b = with_crc(bytes.fromhex(d["data"]) + struct.pack("<17H", *d["record_counts"].values()))
    elif kind in RUNS:
        b = b"".join(with_crc(bytes.fromhex(x) if isinstance(x, str) else view_encode(x) if kind == "view_definitions" else
                              bitmap_encode(x) if "width" in x else
                              struct.pack("<IH", int(x["flash_offset"], 16), x["length"])
                              + (struct.pack("<HH", x["x"], x["y"]) if "x" in x else bytes.fromhex(x["settings"])))
                     for x in d["records"])
    elif kind == "outer_checksum":               # everything it covers was written before it
        b = struct.pack("<H", crc16(img[int(d["covers_from"], 16):s]))
    elif kind in ("block", "line_header"):
        b = with_crc(bytes.fromhex(d["data"]))
    elif kind == "project_code":
        c = d["code"].encode("latin1")
        if len(c) != 12:
            raise ValueError("project code must be 12 characters")
        b = with_crc(c) + b"\0\0"
    elif kind == "checksum":
        b = b"\0\0"
    elif kind in ("raw", "fill"):
        b = bytes.fromhex(d["data"]) if "data" in d else b"\xff" * size
    else:
        raise ValueError("unknown kind " + kind)
    if len(b) != size:
        raise ValueError("%s at %s is now %d bytes, must stay %d" % (kind, d["offset"], len(b), size))
    img[s:s + size] = b


def fix_mounting(f):
    """Rotation and translation follow from height, position and alpha. Recalculate when edited."""
    al, be, ga = f["camera_alpha_beta_gamma_deg"]
    c, s = math.cos(math.radians(al)), math.sin(math.radians(al))
    y, z = -f["camera_height_mm"], f["camera_behind_rear_axle_mm"] - f["rear_overhang_mm"]
    if abs(f["camera_height_part_1_mm"] + f["camera_height_part_2_mm"] - f["camera_height_mm"]) > 0.02:
        f["camera_height_part_2_mm"] = f["camera_height_mm"] - f["camera_height_part_1_mm"]     # the sum in every dataset
    rot = [1.0, 0.0, 0.0, 0.0, c, -s, 0.0, s, c]
    tr = [f["camera_sideways_mm"], -(c * y - s * z), -(s * y + c * z)]
    changed = False
    for n in ("camera", "nominal_camera"):
        if (max(abs(a - b) for a, b in zip(rot, f[n + "_rotation_matrix"])) > 1e-5
                or max(abs(a - b) for a, b in zip(tr, f[n + "_translation_mm"])) > 0.02):
            if be or ga:
                raise ValueError("beta and gamma other than 0 are not supported (no dataset uses them)")
            f[n + "_rotation_matrix"], f[n + "_translation_mm"], changed = rot, tr, True
    if changed:
        NOTES.append("camera matrix recalculated for the new height, angle or position")


LENS = list(zip(range(1, 17, 2), (1.3307514051122755, 0.5850946030070467, -0.0614426819819495, 0.0017492813037900776,
                                 -0.5172166743454125, 0.5349644157172422, -0.24912256897916196, 0.04950724964057205)))


class Picture:
    """Screen points <-> points on the road, for one camera mounting.

    Screen -> correction grid (16 pixel cells, 1/8 units) -> sensor pixel -> lens curve -> road.
    Checked on all 45 datasets: straight ahead lines become straight and parallel on the road.
    """
    X0, Y0, CELL, PITCH, WIDTH, CX, CY = -8.0, -4.0, 16.0, 0.0056, 640, 319.5, 243.5

    def __init__(self, img):
        f = struct_read(img, HEAD, CAR)
        self.rot, self.tr, self.focal = f["camera_rotation_matrix"], f["camera_translation_mm"], f["camera_focal_length_mm"]
        self.grid = decode(img, HEAD + 0x200, HEAD + 0x1692, "correction_grid", 0)["rows"]
        # lens of the camera, one point per 0.1 degree: within 0.001 pixel of the table in its flash
        curve = [(sum(k * (i / 899) ** n for n, k in LENS), 0.84814 * math.tan(math.radians(i / 10))) for i in range(900)]
        self.bent, self.ideal = [q[0] for q in curve], [q[1] for q in curve]

    @staticmethod
    def interp(x, xs, ys):
        i = min(max(bisect.bisect_right(xs, x), 1), len(xs) - 1)
        return ys[i - 1] + (ys[i] - ys[i - 1]) * (x - xs[i - 1]) / (xs[i] - xs[i - 1])

    def source(self, x, y):
        c, w = (x - self.X0) / self.CELL, (y - self.Y0) / self.CELL
        i, j = min(max(math.floor(c), 0), 45), min(max(math.floor(w), 0), 30)
        a, b, g = c - i, w - j, self.grid
        return [(g[j][i][n] * (1 - a) * (1 - b) + g[j][i + 1][n] * a * (1 - b)
                 + g[j + 1][i][n] * (1 - a) * b + g[j + 1][i + 1][n] * a * b) / 8 for n in (0, 1)]

    def road(self, x, y):
        """Point on the road in mm (sideways, lengthwise), None above the horizon."""
        sx, sy = self.source(x, y)
        u = (self.WIDTH - 1 - (sx - 42) / 2 - self.CX) * self.PITCH
        v = ((sy - 6) / 2 - self.CY) * self.PITCH
        rad = math.hypot(u, v)
        if rad >= self.bent[-1]:
            return None
        k = self.interp(rad, self.bent, self.ideal) / rad if rad > 1e-9 else 1.0
        q, R, t = (u * k, v * k, self.focal), self.rot, self.tr
        d = [sum(R[3 * i + n] * q[i] for i in range(3)) for n in range(3)]
        o = [-sum(R[3 * i + n] * t[i] for i in range(3)) for n in range(3)]
        if d[1] <= 1e-9:
            return None
        k = -o[1] / d[1]
        return o[0] + k * d[0], o[2] + k * d[2]

    def screen(self, gx, gz):
        R, t = self.rot, self.tr
        p = [R[3 * i] * gx + R[3 * i + 2] * gz + t[i] for i in range(3)]
        if p[2] <= 1:
            return None
        u, v = self.focal * p[0] / p[2], self.focal * p[1] / p[2]
        rad = math.hypot(u, v)
        if rad >= self.ideal[-1]:
            return None
        k = self.interp(rad, self.ideal, self.bent) / rad if rad > 1e-9 else 1.0
        want = (2 * (self.WIDTH - 1 - (u * k / self.PITCH + self.CX)) + 42, 2 * (v * k / self.PITCH + self.CY) + 6)
        x, y = 360.0, 250.0
        for _ in range(60):                      # search the grid position
            a, b, c = self.source(x, y), self.source(x + .5, y), self.source(x, y + .5)
            j = [2 * (b[0] - a[0]), 2 * (c[0] - a[0]), 2 * (b[1] - a[1]), 2 * (c[1] - a[1])]
            det, ex, ey = j[0] * j[3] - j[1] * j[2], want[0] - a[0], want[1] - a[1]
            if abs(ex) + abs(ey) < 1e-6:
                return x, y
            if abs(det) < 1e-9:
                return None
            x, y = x + (ex * j[3] - ey * j[1]) / det, y + (j[0] * ey - j[2] * ex) / det
        return None


def bar_height(bend, a, d):
    """VW526 crossbar: height difference d pixels right of its left end (a parabola, or straight if bend is 0)."""
    return bend * ((d - a) ** 2 - a * a) / 262144 if bend else a * d / 256


def bar_fit(pts):
    """Bend and a that follow the points best."""
    def error(bend, a):
        return sum((bar_height(bend, a, d) - h) ** 2 for d, h in pts)
    slope = sum(d * h for d, h in pts) / sum(d * d for d, _ in pts)
    best = min(((error(0, a), 0, a) for a in (math.floor(256 * slope), math.ceil(256 * slope))))
    dd = sum(d * d for d, _ in pts)
    for bend in [b for b in range(-60, 61) if b]:
        a = round(-sum(d * (h - bend * d * d / 262144) for d, h in pts) / dd * 131072 / bend)
        if abs(a) < 32768:
            best = min(best, (error(bend, a), bend, a))
    return best[1:]


def uneven(points):
    """Median distance in mm between 47x32 road points and the best even grid."""
    mean = [sum(q[n] for q in points) / len(points) for n in (0, 1)]
    fit = []
    for n in (0, 1):
        a = sum((i % 47 - 23) * q[n] for i, q in enumerate(points)) / sum((i % 47 - 23) ** 2 for i in range(len(points)))
        b = sum((i // 47 - 15.5) * q[n] for i, q in enumerate(points)) / sum((i // 47 - 15.5) ** 2 for i in range(len(points)))
        fit.append((mean[n], a, b))
    d = sorted(math.hypot(*(q[n] - fit[n][0] - fit[n][1] * (i % 47 - 23) - fit[n][2] * (i // 47 - 15.5) for n in (0, 1)))
               for i, q in enumerate(points))
    return d[len(d) // 2]


def move_road_grids(was, now, blocks):
    """The view from above: grid points keep their place on the road. Uses the correction grid of the same view."""
    at = {int(d["offset"], 16): d for d in blocks}
    recs = {d["kind"]: d["records"] for d in blocks if "records" in d}
    find = lambda kind, i: at.get(HEAD + int(recs[kind][i]["flash_offset"], 16)) if i is not None else None
    moved, left, main = set(), set(), was.grid
    for v in recs["view_definitions"]:
        g, c = find("ground_grid_directory", v["ground_grid"]), find("correction_grid_directory", v["correction_grid"])
        if not g or g["kind"] != "ground_grid" or g["offset"] in moved | left:
            continue
        if not c or c["kind"] != "correction_grid":
            left.add(g["offset"]); continue
        was.grid = now.grid = c["rows"]
        road = [was.road(x / 8, y / 8) for row in g["rows"] for x, y in row]
        if None in road or uneven(road) > 100:
            left.add(g["offset"]); continue
        # the shift is added to the stored value, so rounding does not add up
        shift = {}
        for n, q in enumerate(road):
            a, b = now.screen(*q), was.screen(*q)
            if a and b:
                shift[n % 47, n // 47] = 8 * (a[0] - b[0]), 8 * (a[1] - b[1])
        lost = 1504 - len(shift)
        if lost > 150:
            raise ValueError("road grid at %s cannot be moved (%d points outside the lens)" % (g["offset"], lost))
        if lost:                                 # corner points outside the lens go with the nearest other point
            NOTES.append("%d corner points of the road grid at %s are outside the lens, moved like their neighbours" % (lost, g["offset"]))
        flat_ = []
        for n, (x, y) in enumerate(q for row in g["rows"] for q in row):
            c = n % 47, n // 47
            dx, dy = shift.get(c) or shift[min(shift, key=lambda k: (k[0] - c[0]) ** 2 + (k[1] - c[1]) ** 2)]
            flat_.append([round(x + dx), round(y + dy)])
        if any(not (0 <= x < 8192 and 0 <= y < 4096) for x, y in flat_):
            cut = sum(not (0 <= x < 8192 and 0 <= y < 4096) for x, y in flat_)
            NOTES.append("%d points of the road grid at %s end at the edge of its number range" % (cut, g["offset"]))
            flat_ = [[min(max(x, 0), 8191), min(max(y, 0), 4095)] for x, y in flat_]
        g["rows"] = [flat_[r * 47:r * 47 + 47] for r in range(32)]
        moved.add(g["offset"])
    was.grid = now.grid = main
    return len(moved), len(left)


def move_visible_road(was, now, blocks):
    """The outline of the visible road for the calculated lines: picture edge, from the horizon down and back up."""
    def horizon(cam, x):
        low, high = 0.0, 400.0                   # above the horizon road() gives None
        if cam.road(x, high) is None or cam.road(x, low) is not None:
            raise ValueError("the horizon is outside the picture, the visible road cannot be calculated")
        for _ in range(50):
            mid = (low + high) / 2
            low, high = (mid, high) if cam.road(x, mid) is None else (low, mid)
        return high

    if (was.rot, was.tr, was.focal) == (now.rot, now.tr, now.focal):
        return 0
    count = 0
    for d in blocks:
        if d["kind"] not in ("visible_road", "slope_table"):
            continue
        if "edge_mm" not in d:
            v = d.pop("slope_and_offset")
            d["edge_mm"], d["points"], d["kind"] = [v[i:i + 2] for i in range(0, 128, 2)], d.pop("lines"), "visible_road"
        spots = [was.screen(*q) for q in d["edge_mm"]]
        if None in spots:
            raise ValueError("the visible road at %s does not fit the camera of this dataset" % d["offset"])
        bottom = max(y for _, y in spots)
        for i, (x, y) in enumerate(spots):
            a, b = horizon(was, x), horizon(now, x)
            q = now.road(x, bottom - (bottom - y) * (bottom - b) / (bottom - a))
            if q is None:
                raise ValueError("point %d of the visible road at %s ends above the horizon" % (i, d["offset"]))
            d["edge_mm"][i] = list(q)
        count += 1
    return count


def move_lines(old, new, blocks):
    """Move the guide lines so that they mark the same places on the road with the new mounting."""
    was, now, img = Picture(old), Picture(new), bytearray(new)
    count = Counter()
    far = 0.0

    def move(x, y):
        nonlocal far
        g = was.road(x, y)
        q = g and now.screen(*g)
        if not q or not (-1000 < q[0] < 2000 and -1000 < q[1] < 2000):
            raise ValueError("guide line point %d,%d cannot be moved (above the horizon or outside the lens)" % (x, y))
        count["points"] += 1
        count["points outside the picture"] += not (0 <= q[0] < 720 and 0 <= q[1] < 500) and 0 <= x < 720 and 0 <= y < 500
        far = max(far, math.hypot(q[0] - x, q[1] - y))
        return q

    for d in blocks:
        s, z = int(d["offset"], 16), 0
        e, kind = s + int(d["size"], 16), d["kind"]
        if kind not in ("guide_lines", "short_lines"):
            continue
        z = next(q[3] for q in parse(old) if q[0] == s)
        if z == 0x22:
            count["trailer line records left alone"] += (e - s) // z
            continue
        for p in range(s, e, z):
            q = words(img[p:p + z - 2])
            first = len(q) % 2                   # the short lines start with a flag
            for g in range(first, first + (len(q) - first) // 8 * 8, 8):
                if g + 8 > (32 if z == 0x66 else 64) + first or -1 in q[g:g + 8] or not any(q[g:g + 8]):
                    continue                     # unused curve
                for i in range(g, g + 8, 2):
                    q[i], q[i + 1] = (round(v) for v in move(q[i], q[i + 1]))
            if z == 0x9A:                        # two crossbars: x1, y1, x2, 0, slope * 256, thickness
                for g in (64, 70):
                    x1, y1, x2, _, slope, _ = q[g:g + 6]
                    if x1 == -1 or not (x1 or x2) or x1 == x2:
                        continue
                    a, b = move(x1, y1), move(x2, y1 + slope * (x2 - x1) / 256)
                    q[g], q[g + 1], q[g + 2] = round(a[0]), round(a[1]), round(b[0])
                    q[g + 4] = round(256 * (b[1] - a[1]) / (b[0] - a[0]))
            if z == 0x66:                        # three crossbars: x1, y1, x2, bend, a, thickness
                for g in (32, 38, 44):
                    x1, y1, x2, bend, a = q[g:g + 5]
                    if x1 == -1 or x1 == x2:
                        continue
                    pts = [move(x1 + (x2 - x1) * i / 8, y1 + bar_height(bend, a, (x2 - x1) * i / 8)) for i in range(9)]
                    q[g], q[g + 1], q[g + 2] = round(pts[0][0]), round(pts[0][1]), round(pts[-1][0])
                    if any(abs(b[0] - c[0]) > .01 or abs(b[1] - c[1]) > .01 for b, c in zip(
                            pts, [(x1 + (x2 - x1) * i / 8, y1 + bar_height(bend, a, (x2 - x1) * i / 8)) for i in range(9)])):
                        q[g + 3], q[g + 4] = bar_fit([(x - pts[0][0], y - pts[0][1]) for x, y in pts])
            img[p:p + z] = with_crc(struct.pack("<%dh" % len(q), *q))
        d.update(decode(bytes(img), s, e, kind, z))
    moved, left = move_road_grids(was, now, blocks)
    if move_visible_road(was, now, blocks):
        NOTES.append("the outline of the visible road was calculated again")
    NOTES.append("road grids moved: %d%s" % (moved, ", left alone: %d (not an even road grid)" % left if left else ""))
    NOTES.append("guide lines moved: %s, largest move %.0f pixels" % (", ".join("%d %s" % (v, k) for k, v in count.items() if v), far))
    NOTES.append("fixed pictures and trailer lines were not moved.")


def seal(img):
    """Region checksums, then the header CRC32. Records already have theirs."""
    A = HEAD
    for s, e in ((0, 0xFFF0), (0x10000, 0x1FFF0), (0x20000, 0x2FFFE)):
        struct.pack_into("<H", img, A + e, crc16(img[A + s:A + e]))
    struct.pack_into("<I", img, 0x3F0, zlib.crc32(img[:0x3F0]) ^ 0xFFFFFFFF)


def to_json(img):
    return [{"offset": "%05X" % s, "size": "%X" % (e - s), "kind": k, "status": STATUS[k]} | decode(img, s, e, k, z)
            for s, e, k, z in parse(img)]


def from_json(blocks):
    img, p = bytearray(SIZE), 0
    for d in blocks:
        if int(d["offset"], 16) != p:
            raise ValueError("gap or overlap at %s" % d["offset"])
        encode(d, img)
        p += int(d["size"], 16)
    if p != SIZE:
        raise ValueError("blocks end at %X instead of %X" % (p, SIZE))
    seal(img)
    return bytes(img)


def problems(img):
    bad = []
    if len(img) != SIZE:
        return ["unpacked size is %d, expected %d" % (len(img), SIZE)]
    if struct.unpack_from("<I", img, 0x3F0)[0] != zlib.crc32(img[:0x3F0]) ^ 0xFFFFFFFF:
        bad.append("header CRC32")
    if struct.unpack_from("<I", img, 0x14)[0] != LAYOUT_STAMP:
        bad.append("layout stamp at 00014 is not %08X: firmware 0231 then uses its own default header" % LAYOUT_STAMP)
    if img[5:14] not in (b"5Q0980556", b"7P6980556"):   # the camera compares it with its own part number
        bad.append("part number at 00005 is not 5Q0980556 or 7P6980556: the camera then sets a wrong dataset fault")
    for name, s, e in (("car data", 0, 0x1E2), ("correction grid", 0x200, 0x1692), ("region 1", 0, 0xFFF2),
                       ("region 2", 0x10000, 0x1FFF2), ("display setup", 0x20004, 0x20090),
                       ("project code", 0x2FFF0, 0x2FFFE), ("region 3", 0x20000, 0x30000)):
        if not crc_ok(img, HEAD + s, HEAD + e):
            bad.append(name)
    for s, e, k, z in parse(img):                # lists of more than 256 bytes: every piece has its own CRC16
        if k == "registers" and e - s > 258:
            for q in range(s, e - 2, 256):
                if not crc_ok(img, q, min(q + 256, e - 2)):
                    bad.append("register list piece at %05X" % q)
    return bad
