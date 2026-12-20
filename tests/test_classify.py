import pytest

from homewifiradar.classify import classify
from homewifiradar.model import Device


def make(**fields) -> Device:
    device = Device(ip=fields.pop("ip", "192.168.0.50"), mac=fields.pop("mac", "00:00:5e:00:53:50"))
    for name, value in fields.items():
        setattr(device, name, value)
    classify(device)
    return device


@pytest.mark.parametrize(
    "fields, kind",
    [
        ({"is_gateway": True}, "router"),
        ({"is_self": True}, "self"),
        ({"names": {"router": "Galaxy-S21"}, "randomized_mac": True}, "phone"),
        ({"names": {"mdns": "Android_ABCDEFGH"}, "randomized_mac": True}, "phone"),
        ({"names": {"mdns": "iPad"}, "model": "J000AP", "open_ports": [62078], "randomized_mac": True}, "tablet"),
        ({"randomized_mac": True, "open_ports": [62078], "ttl": 64}, "apple_mobile"),
        ({"randomized_mac": True, "ttl": 64}, "mobile"),
        ({"names": {"dns": "55ZX900_SERIES"}, "open_ports": [445]}, "tv"),
        ({"names": {"netbios": "DMR-XXXX_XX1000"}}, "recorder"),
        ({"names": {"router": "WORK-PC1234"}}, "pc"),
        ({"names": {"router": "DESKTOP-ABC1234"}, "ttl": 128}, "pc"),
        ({"names": {"mdns": "PS5-ABCDEF"}}, "game"),
        ({"vendor": "Nintendo Co.,Ltd"}, "game"),
        ({"vendor": "TP-Link Systems Inc.", "names": {"router": "C200"}}, "camera"),
        ({"mdns_services": ["_googlecast._tcp"]}, "tv"),
        ({"mdns_services": ["_ipp._tcp"]}, "printer"),
        ({"open_ports": [9100]}, "printer"),
        ({"ttl": 255}, "iot"),
        ({}, "unknown"),
        ({"randomized_mac": True, "ttl": 128}, "unknown"),  # Windows のランダム MAC かもしれず決めない
        ({"ttl": 128}, "unknown"),  # TTL 128 だけでは決めない（テレビでも見かける）
    ],
)
def test_kinds(fields, kind):
    assert make(**fields).kind == kind


def test_confidence_levels():
    assert make(names={"router": "Galaxy-S21"}).confidence == "high"
    assert make(vendor="Nintendo Co.,Ltd").confidence == "medium"
    assert make(randomized_mac=True, ttl=64).confidence == "low"
    assert make().confidence == "low"


def test_evidence_strongest_first_and_kept_as_text():
    device = make(names={"mdns": "iPad"}, model="J000AP", open_ports=[62078], randomized_mac=True, ttl=64)
    assert "iPad" in device.evidence[0]
    assert any("62078" in text for text in device.evidence)
    assert any("TTL が 64" in text for text in device.evidence)
    assert device.kind_label == "タブレット"
    assert device.icon


def test_randomized_note_is_added_once():
    device = make(randomized_mac=True)
    classify(device)
    assert sum("ランダム化されているため" in note for note in device.notes) == 1


def test_unknown_service_is_kept_as_evidence():
    device = make(mdns_services=["_something-new._tcp"])
    assert device.kind == "unknown"
    assert any("_something-new._tcp" in text for text in device.evidence)
