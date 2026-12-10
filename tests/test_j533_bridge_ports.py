"""J533 RAM-bridge stock Port_Init replay (ch2 Extended CAN TX fix)."""

from __future__ import annotations

from contitool.can.hw_applets import build_j533_can_bridge_applet


def test_full_port_init_is_opt_in_and_grows_the_applet() -> None:
    for ch in (0, 1, 2, 4, 5):
        plain = build_j533_can_bridge_applet(ch)
        assert build_j533_can_bridge_applet(ch, full_port_init=False) == plain
        assert len(build_j533_can_bridge_applet(ch, full_port_init=True)) > len(plain)


def _auto_bridge(channel: int = 2, **kw):
    from contitool.can.bridge import J533CanBridge

    return J533CanBridge("COM_TEST", interface="slcan", target_channel=channel, **kw)


def test_stock_ports_auto_replays_only_for_known_port_tables(monkeypatch) -> None:
    import hashlib

    from contitool.can import bridge as bridge_mod
    from contitool.can import workflows

    good = b"\x5a" * bridge_mod.STOCK_PORT_TABLES_LEN
    monkeypatch.setattr(bridge_mod, "STOCK_PORT_TABLES_SHA256", hashlib.sha256(good).hexdigest())
    reads: list[tuple[int, int]] = []

    def fake_read(link, address, length, **kw):
        reads.append((address, length))
        return good

    monkeypatch.setattr(workflows, "read_memory_bytes", fake_read)
    b = _auto_bridge(2)
    assert b._resolve_full_port_init(object()) is True
    assert reads == [(bridge_mod.STOCK_PORT_TABLES_ADDR, bridge_mod.STOCK_PORT_TABLES_LEN)]
    assert b.stock_ports_info["used"] is True

    monkeypatch.setattr(workflows, "read_memory_bytes", lambda *a, **k: b"\x00" * bridge_mod.STOCK_PORT_TABLES_LEN)
    b = _auto_bridge(2)
    assert b._resolve_full_port_init(object()) is False
    assert b.stock_ports_info["reason"] == "unknown tables"


def test_stock_ports_auto_falls_back_on_read_error_and_skips_other_channels(monkeypatch) -> None:
    from contitool.can import workflows

    def boom(*a, **k):
        raise TimeoutError("no 0x6F1")

    monkeypatch.setattr(workflows, "read_memory_bytes", boom)
    b = _auto_bridge(2)
    assert b._resolve_full_port_init(object()) is False
    assert b.stock_ports_info["reason"].startswith("read failed")

    called: list[int] = []
    monkeypatch.setattr(workflows, "read_memory_bytes", lambda *a, **k: called.append(1))
    b = _auto_bridge(0)
    assert b._resolve_full_port_init(object()) is False and not called

    assert _auto_bridge(0, full_port_init=True)._resolve_full_port_init(object()) is True
    assert _auto_bridge(2, full_port_init=False)._resolve_full_port_init(object()) is False
