"""機器 1 台分の情報。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .probes import PROBE_PORTS

# 名前の出どころ。先にあるものほど信頼して、表示する名前に使う。
NAME_SOURCES = ("comment", "router", "mdns", "netbios", "dns")
NAME_SOURCE_LABELS = {
    "comment": "ルーターに付けたコメント",
    "router": "ルーター（機器が名乗った名前）",
    "mdns": "mDNS",
    "netbios": "NetBIOS",
    "dns": "DNS（逆引き）",
}


@dataclass
class WirelessClient:
    """ルーターが見ている無線の接続 1 台分。"""

    mac: str
    hostname: str | None = None
    rssi: int | None = None
    band: str | None = None
    ssid: str | None = None
    section: str | None = None
    phy: str | None = None
    bandwidth_mhz: int | None = None
    streams: int | None = None
    beamforming: bool | None = None
    mu_mimo: bool | None = None
    down_mbps: float | None = None
    up_mbps: float | None = None
    comment: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Device:
    ip: str | None
    mac: str | None
    names: dict[str, str] = field(default_factory=dict)
    vendor: str | None = None
    randomized_mac: bool = False
    ttl: int | None = None
    responded_ping: bool = False
    in_arp: bool = False
    open_ports: list[int] = field(default_factory=list)
    mdns_services: list[str] = field(default_factory=list)
    model: str | None = None
    wireless: WirelessClient | None = None
    is_self: bool = False
    is_gateway: bool = False
    kind: str = "unknown"
    kind_label: str = "不明"
    icon: str = "❔"
    confidence: str = "low"
    evidence: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        """スキャンをまたいで同じ機器だと分かるための鍵（MAC、無ければ IP）。"""
        return self.mac or self.ip or ""

    @property
    def display_name(self) -> str:
        for source in NAME_SOURCES:
            name = self.names.get(source)
            if name:
                return name
        if self.is_self:
            return "このPC"
        if self.is_gateway:
            return "ルーター"
        if self.vendor:
            return self.vendor
        return self.ip or self.mac or "?"

    @property
    def state(self) -> str:
        if self.is_self:
            return "このPC"
        if self.responded_ping:
            return "応答あり"
        if self.in_arp:
            return "応答なし（記録だけ）"
        if self.wireless is not None:
            return "ルーターの一覧だけ"
        return "不明"

    @property
    def rssi(self) -> int | None:
        return self.wireless.rssi if self.wireless else None

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "ip": self.ip,
            "mac": self.mac,
            "display_name": self.display_name,
            "names": [
                {"source": s, "label": NAME_SOURCE_LABELS[s], "name": self.names[s]}
                for s in NAME_SOURCES
                if self.names.get(s)
            ],
            "vendor": self.vendor,
            "randomized_mac": self.randomized_mac,
            "ttl": self.ttl,
            "responded_ping": self.responded_ping,
            "in_arp": self.in_arp,
            "ports": [{"port": p, "label": PROBE_PORTS.get(p)} for p in self.open_ports],
            "mdns_services": list(self.mdns_services),
            "model": self.model,
            "wireless": self.wireless.to_dict() if self.wireless else None,
            "is_self": self.is_self,
            "is_gateway": self.is_gateway,
            "kind": self.kind,
            "kind_label": self.kind_label,
            "icon": self.icon,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "notes": list(self.notes),
            "state": self.state,
        }
