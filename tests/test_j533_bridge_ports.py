"""J533 RAM-bridge stock Port_Init replay (ch2 Extended CAN TX fix)."""

from __future__ import annotations

from contitool.can.hw_applets import build_j533_can_bridge_applet


def test_full_port_init_is_opt_in_and_grows_the_applet() -> None:
    for ch in (0, 1, 2, 4, 5):
        plain = build_j533_can_bridge_applet(ch)
        assert build_j533_can_bridge_applet(ch, full_port_init=False) == plain
        assert len(build_j533_can_bridge_applet(ch, full_port_init=True)) > len(plain)
