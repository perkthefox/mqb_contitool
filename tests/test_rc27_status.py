"""RC27 scan and confirmation text, using synthetic passports only."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from contitool.can.ecus import (
    BusScanResult,
    DiscoveredEcu,
    _build_slave_ecu,
    get_ecu_spec,
)
from contitool.i18n import get_lang, set_lang, tr

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _scan_unit(
    pn: str, sw: str, odx: str, gateway: bool, *, bridge: bool = True, target: str = "fpke"
) -> DiscoveredEcu:
    ident = [
        {"did": did, "value": value, "label_ru": did, "label_en": did}
        for did, value in (("F187", pn), ("F189", sw), ("F19E", odx))
    ]
    return _build_slave_ecu(
        get_ecu_spec(target),
        ident,
        via_gateway=gateway,
        gateway_bridge_capable=gateway and bridge,
        interface="slcan",
        bus_injected=False,
        in_fbl=False,
    )


@pytest.mark.parametrize("lang", ["ru", "en", "tr", "zh"])
def test_failed_readback_reports_a_reason_without_exposing_record_or_path(lang: str) -> None:
    from contitool.can.kombi import _verification_failure_message

    original = get_lang()
    try:
        set_lang(lang)
        path = Path("private-session") / "Dflash_readback.bin"
        mismatch = _verification_failure_message(0x4F, current=True, readback=path)
        missing = _verification_failure_message(0x4F, current=False, readback=path)
        assert tr("can.kombi.verify_data_mismatch") in mismatch
        assert tr("can.kombi.verify_current_missing") in missing
        assert mismatch != missing
        for message in (mismatch, missing):
            assert "0x4F" in message and path.name in message
            assert "private-session" not in message
    finally:
        set_lang(original)


@pytest.mark.parametrize("gateway", [False, True])
def test_verified_cluster_status_uses_the_layout_record_count(gateway: bool) -> None:
    for pn, version, count in (("8V0920860E", "2220", 130), ("5NA920740B", "0310", 132)):
        cluster = _scan_unit(pn, version, "EV_DashBoardVDDMQBAB", gateway)
        assert cluster.officially_supported
        assert str(count) in cluster.access_summary


@pytest.mark.parametrize("gateway", [False, True])
@pytest.mark.parametrize("lang", ["ru", "en", "tr", "zh"])
def test_cluster_scan_distinguishes_incompatible_unverified_and_verified(gateway: bool, lang: str) -> None:
    original = get_lang()
    try:
        set_lang(lang)
        # #329 has no full passport attached. A synthetic vendor marker, not PN or SW alone,
        # must account for the difference between these two scan results.
        other = _scan_unit("3G0920741", "5320", "EV_DashBoardJCIMQBAB", gateway)
        assert other.uds_available and not other.memory_access_available
        assert other.access_summary == (
            tr("can.ecus.via_gateway_uds_only") if gateway else tr("common.direct_can_uds_only")
        )
        assert other.memory_unavailable_reason == other.support_warning
        assert other.support_warning and "3G0920741" in other.support_warning
        assert other.display_name == tr("labels.targets.instrument_cluster")
        assert other.to_ident_dict()["capabilities"] == ["uds"]
        assert other.bridge_available is gateway

        # 8-inch Digital Cockpit Basic / FPK Entry (*920320*, #450) is incompatible with 10.25-inch FPK_E Level-8 memory access.
        for pn, sw, odx in (
            ("3G0920320F", "7851", ""),
            ("3G0920320C", "6170", ""),
        ):
            fpk_entry = _scan_unit(pn, sw, odx, gateway)
            assert fpk_entry.uds_available and not fpk_entry.memory_access_available
            assert fpk_entry.access_summary == (
                tr("can.ecus.via_gateway_uds_only") if gateway else tr("common.direct_can_uds_only")
            )
            assert fpk_entry.memory_unavailable_reason == fpk_entry.support_warning
            assert fpk_entry.support_warning and pn in fpk_entry.support_warning and sw in fpk_entry.support_warning
            assert fpk_entry.to_ident_dict()["capabilities"] == ["uds"]

        # #326 and #331 reported unverified versions, not a proven vendor/family mismatch.
        for pn, sw, odx in (
            ("3G0920741", "5320", ""),
            ("3G0920791C", "3197", ""),
            ("5E0920751F", "2800", "EV_DashBoardVDDMQBAB"),
        ):
            ecu = _scan_unit(pn, sw, odx, gateway)
            assert not ecu.officially_supported and ecu.support_warning
            assert ecu.display_name == ecu.spec.short_name
            assert pn in ecu.support_warning and sw in ecu.support_warning
            assert ecu.memory_access_available and not ecu.memory_unavailable_reason
            route = tr("common.direct_can")
            if gateway:
                route = (
                    tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch", ch=0)
                    if ecu.kind == "fpke"
                    else tr("common.via_j533_gateway_uds")
                )
            assert ecu.access_summary == tr("can.ecus.cluster_memory_unverified", route=route)
            assert "132" not in ecu.access_summary

        verified = _scan_unit("83A920700D", "5320", "EV_DashBoardAU27X", gateway)
        assert verified.officially_supported and verified.memory_access_available
        assert verified.access_summary == (
            tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch", ch=0)
            if gateway
            else tr("can.ecus.direct_can_full_access")
        )
        assert _scan_unit("", "", "", gateway).memory_access_available
        unbridged = _scan_unit("3G0920791C", "3197", "", True, bridge=False)
        assert not unbridged.memory_access_available
        assert unbridged.access_summary == tr("can.ecus.via_gateway_uds_only")
    finally:
        set_lang(original)


@pytest.mark.parametrize("gateway", [False, True])
def test_cluster_status_in_bus_dialog_and_workspace(gateway: bool) -> None:
    from PySide6.QtWidgets import QApplication, QLabel, QPushButton

    from contitool.gui.connection import CanConnection
    from contitool.gui.dialogs.identified import EcuFoundDialog
    from contitool.gui.screens.bus import BusScreen
    from contitool.gui.screens.fpke import FpkeScreen
    from contitool.gui.screens.kombi import KombiScreen
    from contitool.gui.worker import OperationRunner

    app = QApplication.instance() or QApplication([])
    conn, runner = CanConnection(), OperationRunner()
    bus = BusScreen(conn, runner)
    fpke, kombi = FpkeScreen(conn, runner), KombiScreen(conn, runner)
    for ecu, enabled in (
        (_scan_unit("3G0920741", "5320", "EV_DashBoardJCIMQBAB", gateway), False),
        (_scan_unit("3G0920741", "5320", "EV_DashBoardJCIMQBAB", gateway, target="kombi"), False),
        (_scan_unit("3G0920320C", "6170", "", gateway), False),
        (_scan_unit("3G0920791C", "3197", "", gateway), True),
        (_scan_unit("5E0920751F", "2800", "EV_DashBoardVDDMQBAB", gateway), True),
    ):
        is_kombi = ecu.kind == "kombi"
        workspace = kombi if is_kombi else fpke
        bus.set_scan_result(BusScanResult("gateway" if gateway else "direct", [ecu]))
        app.processEvents()
        assert bus.tree is not None and bus.details is not None
        card = bus.details.currentWidget()
        assert card is not None
        caption = tr("ui.bus.memory_unverified") if enabled else ecu.access_summary
        badge = next(label for label in card.findChildren(QLabel) if label.text() == caption)
        assert badge.property("tone") == "warn"
        if enabled:
            assert badge.toolTip() == badge.accessibleDescription() == ecu.access_summary
            assert not badge.wordWrap()
        buttons = {btn.text(): btn.isEnabled() for btn in card.findChildren(QPushButton)}
        assert buttons[tr("ui.bus.read_sl_7") if is_kombi else tr("ui.bus.read_level_8")] is enabled
        assert buttons[tr("ui.bus.write_eel") if is_kombi else tr("ui.bus.write_dataflash")] is enabled
        assert buttons[tr("ui.bus.open_kombi_uds") if is_kombi else tr("ui.bus.open_cluster_uds")]
        assert buttons[tr("common.read_fault_codes")]
        ident = ecu.to_ident_dict()
        dlg = EcuFoundDialog(ident, conn)
        assert bool(dlg.unsupported) is not enabled
        assert (dlg.btn_ok is not None and dlg.btn_ok.isEnabled()) is enabled
        if not enabled:
            assert not hasattr(dlg, "btn_restore")
            assert tr("labels.targets.instrument_cluster") in bus.tree.nodes[0].accessibleName()
            # The direct identification path can omit scan capabilities and the unavailable reason.
            legacy = EcuFoundDialog({"ecu_kind": ecu.kind, "ident": ecu.ident}, conn)
            assert legacy.unsupported and legacy.btn_ok is None
            legacy.close()
        dlg.close()
        workspace.open_from_ident(ident)
        assert workspace.btn_restore.isEnabled() is enabled
        assert workspace.btn_can_ctrl.isEnabled()
        page = workspace.page_area.widget()
        assert page is not None
        actions = {btn.text(): btn.isEnabled() for btn in page.findChildren(QPushButton)}
        assert actions[tr("common.read_ecu_sl_7") if is_kombi else tr("common.read_ecu")] is enabled
        assert actions[tr("ui.cluster.memory.restore_file")] is enabled
        if gateway and (not enabled or is_kombi):
            assert workspace.pill_source.text() == tr("common.via_j533_gateway_uds")
            assert workspace.pill_source.property("tone") != "ok"
        elif not gateway:
            expected_route = tr("common.direct_can") if enabled else tr("common.direct_can_uds_only")
            assert workspace.pill_source.text() == expected_route
        if is_kombi and enabled:
            assert tr("ui.dialog.identified.supplier_level_7_sl_7_will_be") in [
                lbl.text() for lbl in page.findChildren(QLabel)
            ]

    confirmed = _scan_unit("5NA920740B", "0310", "EV_DashBoardVDDMQBAB", gateway)
    kombi.open_from_ident(confirmed.to_ident_dict())
    if gateway:
        assert kombi.pill_source.text() == tr("ui.kombi.via_j533_gateway_uds_sl_7")


@pytest.mark.parametrize(
    ("target", "pn", "sw", "odx"),
    [
        ("fpke", "5E0920751F", "2800", "EV_DashBoardJCIMQBAB"),
        ("kombi", "5E0920751F", "2800", "EV_DashBoardVDDMQBAB"),
        ("bcm", "5Q0937084CG", "9999", ""),
        ("mrr", "3Q0907572B", "9999", ""),
        ("ars4b", "2Q0907572AA", "9999", ""),
        ("elv", "2Q0905861", "9999", ""),
    ],
)
def test_warning_retranslates_without_modifying_scan(target: str, pn: str, sw: str, odx: str) -> None:
    from PySide6.QtWidgets import QApplication, QLabel

    from contitool.gui.connection import CanConnection
    from contitool.gui.dialogs.identified import EcuFoundDialog
    from contitool.gui.screens.bus import BusScreen
    from contitool.gui.worker import OperationRunner

    app = QApplication.instance() or QApplication([])
    original = get_lang()
    try:
        set_lang("en")
        ecu = _scan_unit(pn, sw, odx, True, target=target)
        recorded = ecu.to_ident_dict()
        conn = CanConnection()
        bus = BusScreen(conn, OperationRunner())
        bus.set_scan_result(BusScanResult("gateway", [ecu]))
        for language in ("ru", "tr", "zh", "en"):
            set_lang(language)
            app.processEvents()
            expected = _scan_unit(pn, sw, odx, True, target=target).support_warning
            assert bus.tree is not None and bus.details is not None
            card = bus.details.currentWidget()
            assert card is not None
            assert expected and bus.tree.nodes[0].toolTip() == expected
            assert expected in [lbl.text() for lbl in card.findChildren(QLabel)]
            dialog = EcuFoundDialog(recorded, conn)
            assert expected in [lbl.text() for lbl in dialog.findChildren(QLabel)]
            dialog.close()
            assert ecu.to_ident_dict() == recorded
    finally:
        set_lang(original)
