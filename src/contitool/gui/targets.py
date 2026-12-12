"""Bilingual display data for the bus and the five direct connection choices."""

from __future__ import annotations

from dataclasses import dataclass

from contitool.i18n import tr


@dataclass(frozen=True)
class Target:
    code: str
    address: str
    symbol: str
    name: tuple[str, str]
    family: str
    can_ids: str = ""

    @property
    def title(self) -> str:
        return tr(*self.name)

    @property
    def description(self) -> str:
        if self.code == "all":
            return tr("Шлюз и ведомые блоки", "Gateway and ECUs")
        return self.family

    @property
    def protocol(self) -> str:
        bitrate = tr("500 кбит/с", "500 kbit/s")
        if self.code == "all":
            return f"Diagnosis CAN   ·   {bitrate}"
        network = {"mrr": "Extended CAN", "elv": "Komfort CAN"}.get(self.code, tr("Прямой CAN", "Direct CAN"))
        return f"{network}   ·   {bitrate}   ·   {self.can_ids}"


# The two cluster families and the two radar families share an address.
# The existing identification workflow resolves the variant after a reply.
TARGETS = (
    Target("all", "", "network", ("Вся шина CAN", "Full CAN bus"), "MQB"),
    Target("j533", "19", "gateway", ("Шлюз", "Gateway"), "J533", "0x710 / 0x77A"),
    Target("fpke", "17", "cluster", ("Панель приборов", "Instrument cluster"), "FPK_E / Kombi", "0x714 / 0x77E"),
    Target("bcm", "09", "bcm", ("Блок бортовой сети", "Central electrics"), "BCM J519", "0x70E / 0x778"),
    Target("mrr", "13", "radar", ("Радар ACC", "ACC radar"), "MRR / ARS4B", "0x757 / 0x7C1"),
    Target("elv", "2B", "steering", ("Защёлка руля ELV", "Steering Lock ELV"), "J764", "0x731 / 0x79B"),
)
BY_CODE = {target.code: target for target in TARGETS}
