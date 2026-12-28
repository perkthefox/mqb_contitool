"""Display data for the bus and the direct connection choices."""

from __future__ import annotations

from dataclasses import dataclass

from contitool.i18n import tr


@dataclass(frozen=True)
class Target:
    code: str
    address: str
    symbol: str
    name_key: str
    family: str
    can_ids: str = ""

    @property
    def title(self) -> str:
        return tr(self.name_key)

    @property
    def description(self) -> str:
        if self.code == "all":
            return tr("ui.targets.gateway_ecus")
        return self.family

    @property
    def protocol(self) -> str:
        bitrate = tr("common.500_kbit_s")
        if self.code == "all":
            return f"Diagnosis CAN   ·   {bitrate}"
        network = {"mrr": "Extended CAN", "elv": "Komfort CAN", "rvc": "Infotainment CAN"}.get(self.code, tr("common.direct_can"))
        return f"{network}   ·   {bitrate}   ·   {self.can_ids}"


# The two cluster families and the two radar families share an address.
# The existing identification workflow resolves the variant after a reply.
TARGETS = (
    Target("all", "", "network", "labels.targets.full_can_bus", "MQB"),
    Target("j533", "19", "gateway", "labels.targets.gateway", "J533", "0x710 / 0x77A"),
    Target("fpke", "17", "cluster", "labels.targets.instrument_cluster", "FPK_E / Kombi", "0x714 / 0x77E"),
    Target("bcm", "09", "bcm", "labels.targets.central_electrics", "BCM J519", "0x70E / 0x778"),
    Target("mrr", "13", "radar", "labels.targets.acc_radar", "MRR / ARS4B", "0x757 / 0x7C1"),
    Target("elv", "2B", "steering", "labels.targets.steering_lock_elv", "J764", "0x731 / 0x79B"),
    Target("rvc", "6C", "camera", "labels.targets.rear_camera", "5Q0980556", "0x769 / 0x7D3"),
)
BY_CODE = {target.code: target for target in TARGETS}
