import json

import pytest

from homewifiradar import discovery, netinfo, probes, scanner
from homewifiradar.macaddr import OuiDatabase
from homewifiradar.model import WirelessClient
from homewifiradar.routers.base import RouterAuthError, RouterClient
from homewifiradar.scanner import ScanOptions

NET = netinfo.NetworkInfo(
    ip="192.168.0.9",
    prefix=24,
    gateway="192.168.0.1",
    mac="00:00:5e:00:53:09",
    interface="Wi-Fi",
    network="192.168.0.0/24",
)

ARP = {
    "192.168.0.1": "00:00:5e:00:53:01",
    "192.168.0.4": "7a:00:00:00:00:04",
    "192.168.0.7": "00:00:5e:00:53:07",
    "192.168.0.20": "00:00:5e:00:53:20",
    "10.0.0.5": "00:00:5e:00:53:99",  # 別のネットワークのものは数えない
}


class FakeRouter(RouterClient):
    kind = "fake"
    label = "テスト用ルーター"

    def __init__(self, clients=None, error=None):
        super().__init__(None, "pw")
        self.clients = clients or []
        self.error = error

    def fetch_wireless_clients(self):
        if self.error:
            raise self.error
        return self.clients


@pytest.fixture
def fake_network(monkeypatch):
    monkeypatch.setattr(netinfo, "detect", lambda subnet=None: NET)
    monkeypatch.setattr(netinfo, "wifi_link", lambda: netinfo.WifiLink(ssid="MyHome-5G", rssi=-62))
    monkeypatch.setattr(discovery, "nudge_arp", lambda hosts: None)
    monkeypatch.setattr(
        discovery, "ping_sweep", lambda hosts, timeout_ms=1000: {"192.168.0.1": 64, "192.168.0.4": 64, "192.168.0.7": 64}
    )
    monkeypatch.setattr(discovery, "read_arp_table", lambda network=None: dict(ARP))
    monkeypatch.setattr(
        probes, "mdns_lookup", lambda ip, **kw: probes.MdnsInfo(hostname="PS5-ABCDEF") if ip == "192.168.0.7" else None
    )
    monkeypatch.setattr(probes, "netbios_lookup", lambda ip, **kw: None)
    monkeypatch.setattr(probes, "reverse_dns", lambda ip: None)
    monkeypatch.setattr(probes, "port_open", lambda ip, port, **kw: ip == "192.168.0.1" and port == 80)
    monkeypatch.setattr(scanner.time, "sleep", lambda seconds: None)


def by_ip(result, ip):
    return next(d for d in result.devices if d.ip == ip)


def test_scan_without_router(fake_network):
    phases = []
    result = scanner.scan(ScanOptions(), progress=lambda phase, msg: phases.append(phase), oui=OuiDatabase())
    assert [d.ip for d in result.devices] == ["192.168.0.1", "192.168.0.4", "192.168.0.7", "192.168.0.9", "192.168.0.20"]
    assert phases[0] == "prepare" and phases[-1] == "done"

    gateway = by_ip(result, "192.168.0.1")
    assert gateway.kind == "router" and gateway.open_ports == [80]
    phone = by_ip(result, "192.168.0.4")
    assert phone.randomized_mac and phone.kind == "mobile" and phone.responded_ping
    console = by_ip(result, "192.168.0.7")
    assert console.display_name == "PS5-ABCDEF" and console.kind == "game"
    me = by_ip(result, "192.168.0.9")
    assert me.is_self and me.kind == "self" and me.mac == NET.mac
    quiet = by_ip(result, "192.168.0.20")
    assert quiet.in_arp and not quiet.responded_ping and quiet.state == "応答なし（記録だけ）"
    assert result.router is None


def test_scan_with_router_merges_signal_and_names(fake_network):
    router = FakeRouter(
        [
            WirelessClient(mac="7a:00:00:00:00:04", hostname="Galaxy-S21", rssi=-69, band="5GHz"),
            WirelessClient(mac="00:00:5e:00:53:09", rssi=-66, band="5GHz"),
            WirelessClient(mac="00:00:5e:00:53:30", hostname="C200", rssi=-57, band="2.4GHz"),
            WirelessClient(mac="00:00:5e:00:53:07", hostname="PS5-ABCDEF", rssi=-34, band="2.4GHz", comment="リビング"),
        ]
    )
    oui = OuiDatabase({"00005E": "TP-Link Systems Inc."})
    result = scanner.scan(ScanOptions(router=router), oui=oui)

    assert router.host == "192.168.0.1"  # アドレスを空にするとゲートウェイを使う
    assert result.router["ok"] and result.router["count"] == 4

    phone = by_ip(result, "192.168.0.4")
    assert phone.display_name == "Galaxy-S21"
    assert phone.kind == "phone" and phone.confidence == "high"
    assert phone.wireless.rssi == -69

    console = by_ip(result, "192.168.0.7")
    assert console.display_name == "リビング"  # ルーターに付けたコメントがいちばん優先
    assert console.names["router"] == "PS5-ABCDEF"

    camera = next(d for d in result.devices if d.ip is None)
    assert camera.mac == "00:00:5e:00:53:30"
    assert camera.kind == "camera"
    assert camera.state == "ルーターの一覧だけ"
    assert result.devices[-1] is camera  # IP の無い機器は最後

    wired = by_ip(result, "192.168.0.20")
    assert any("無線一覧に無い" in note for note in wired.notes)
    gateway = by_ip(result, "192.168.0.1")
    assert not any("無線一覧に無い" in note for note in gateway.notes)

    data = result.to_dict()
    json.dumps(data, ensure_ascii=False)  # そのまま画面に送れること
    phone_data = next(d for d in data["devices"] if d["ip"] == "192.168.0.4")
    assert phone_data["similar"] == [{"key": "00:00:5e:00:53:09", "diff": 3}]


def test_router_failure_still_lists_devices(fake_network):
    router = FakeRouter(error=RouterAuthError("ルーターにログインできませんでした。パスワードを確かめてください。"))
    result = scanner.scan(ScanOptions(router=router), oui=OuiDatabase())
    assert result.router["ok"] is False
    assert "パスワード" in result.router["message"]
    assert len(result.devices) == 5


def test_find_by_name(fake_network):
    result = scanner.scan(ScanOptions(), oui=OuiDatabase())
    assert [d.ip for d in result.find("ps5")] == ["192.168.0.7"]
    assert [d.ip for d in result.find("192.168.0.20")] == ["192.168.0.20"]
