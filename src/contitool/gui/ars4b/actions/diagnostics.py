"""Radar status and trouble code commands."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from contitool.can.ecus import can_uds_clear_dtc, can_uds_read_dtc
from contitool.core.ars4b import ARS4B_UDS_RX_ID, ARS4B_UDS_TX_ID
from contitool.gui.ars4b.actions.compat import call_ars4b
from contitool.gui.ars4b.reports import normalize_dtcs
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def read_status(screen: Ars4bScreen, *, status_task: Callable[..., Any]) -> None:
    if not screen.require_connection():
        return
    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return call_ars4b(
            status_task,
            port,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("Чтение паспорта и статуса радара ARS4B", "Reading the ARS4B radar passport & status"),
        task,
        on_success=lambda res, g=gen: screen._on_status_read(res, expected_gen=g),
    )


def on_status_read(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen._offline_mode = False
    screen._apply_status_result(res)
    screen.refresh()
    screen.changed.emit()


def read_dtcs(screen: Ars4bScreen) -> None:
    if not screen.require_connection():
        return
    port, iface, via_gw, _gw_br, _gw_ch = screen._snapshot_routing()
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return can_uds_read_dtc(
            port,
            ARS4B_UDS_TX_ID,
            ARS4B_UDS_RX_ID,
            interface=iface,
            ecu_kind="ars4b",
            via_gateway=via_gw,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("Чтение ошибок DTC радара 13 ARS4B", "Reading 13 ARS4B radar DTCs"),
        task,
        on_success=lambda res, g=gen: _on_dtcs_read(screen, res, expected_gen=g),
    )


def _on_dtcs_read(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.dtcs = normalize_dtcs(res.get("dtcs") or [])
    screen.refresh()
    screen.changed.emit()


def clear_dtcs(screen: Ars4bScreen) -> None:
    if not screen.require_connection():
        return
    port, iface, via_gw, _gw_br, _gw_ch = screen._snapshot_routing()
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        can_uds_clear_dtc(
            port,
            ARS4B_UDS_TX_ID,
            ARS4B_UDS_RX_ID,
            interface=iface,
            ecu_kind="ars4b",
            via_gateway=via_gw,
            reporter=rep,
        )
        return can_uds_read_dtc(
            port,
            ARS4B_UDS_TX_ID,
            ARS4B_UDS_RX_ID,
            interface=iface,
            ecu_kind="ars4b",
            via_gateway=via_gw,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("Сброс ошибок DTC радара 13 ARS4B", "Clearing 13 ARS4B radar DTCs"),
        task,
        on_success=lambda res, g=gen: _on_dtcs_read(screen, res, expected_gen=g),
    )
