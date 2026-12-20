from homewifiradar.netinfo import parse_netsh_wlan, parse_nmcli

NETSH_EN = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Example Wireless Adapter
    Physical address       : 00:00:5e:00:53:09
    State                  : connected
    SSID                   : MyHome-5G
    AP BSSID               : 00:00:5e:00:53:01
    Band                   : 5 GHz
    Channel                : 48
    Radio type             : 802.11ax
    Signal                 : 80%
    Rssi                   : -66
"""

NETSH_JA = """
システムに 1 インターフェイスがあります:

    名前                   : Wi-Fi
    状態                   : 接続されました
    SSID                   : MyHome-2G
    AP BSSID               : 00:00:5e:00:53:01
    バンド                 : 2.4 GHz
    チャネル               : 6
    シグナル               : 92%
"""


def test_netsh_english():
    link = parse_netsh_wlan(NETSH_EN)
    assert link.ssid == "MyHome-5G"
    assert link.signal_percent == 80
    assert link.rssi == -66
    assert link.band == "5 GHz"
    assert link.channel == 48


def test_netsh_japanese():
    link = parse_netsh_wlan(NETSH_JA)
    assert link.ssid == "MyHome-2G"
    assert link.signal_percent == 92
    assert link.rssi is None
    assert link.band == "2.4 GHz"
    assert link.channel == 6


def test_netsh_not_connected():
    assert parse_netsh_wlan("There is 1 interface on the system:\n    State : disconnected\n") is None
    assert parse_netsh_wlan("") is None


def test_nmcli_active_line_and_escaped_colon():
    text = "no:Neighbor:40:2412 MHz:1\nyes:My\\:Home:72:5180 MHz:36\n"
    link = parse_nmcli(text)
    assert link.ssid == "My:Home"
    assert link.signal_percent == 72
    assert link.band == "5 GHz"
    assert link.channel == 36
