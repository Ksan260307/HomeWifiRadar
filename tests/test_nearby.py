from homewifiradar.model import Device, WirelessClient
from homewifiradar.nearby import signal_label, similar_signal


def radio(name: str, rssi: int, band: str = "5GHz") -> Device:
    device = Device(ip=None, mac=None, names={"router": name})
    device.wireless = WirelessClient(mac="00:00:5e:00:53:01", rssi=rssi, band=band)
    return device


def test_same_band_within_window_sorted_by_difference():
    phone = radio("phone", -69)
    laptop = radio("laptop", -67)
    pc = radio("this-pc", -60)
    tablet = radio("tablet", -49)
    camera = radio("camera", -68, "2.4GHz")  # 帯域が違うので比べない
    wired = Device(ip="192.168.0.20", mac=None)
    devices = [phone, laptop, pc, tablet, camera, wired]

    assert similar_signal(devices, phone) == [(laptop, 2)]
    assert similar_signal(devices, phone, window_db=10) == [(laptop, 2), (pc, 9)]
    assert similar_signal(devices, laptop) == [(phone, -2)]


def test_target_without_signal():
    assert similar_signal([radio("a", -60)], Device(ip="192.168.0.2", mac=None)) == []


def test_signal_label():
    assert signal_label(-45) == "強い"
    assert signal_label(-55) == "やや強い"
    assert signal_label(-69) == "やや弱い"
    assert signal_label(-80) == "弱い"
    assert signal_label(None) == "不明"
