from homewifiradar.discovery import hosts_in, parse_arp_output, parse_ping_lines

# アドレスはすべて説明用（00:00:5e:00:53:xx は文書用に予約された範囲、7a:… はランダム化された形）
WINDOWS_JA = """
インターフェイス: 192.168.0.9 --- 0x5
  インターネット アドレス 物理アドレス           種類
  192.168.0.1           00-00-5e-00-53-01     動的
  192.168.0.4           7a-00-00-00-00-04     動的
  192.168.0.255         ff-ff-ff-ff-ff-ff     静的
  224.0.0.22            01-00-5e-00-00-16     静的
  239.255.255.250       01-00-5e-7f-ff-fa     静的

インターフェイス: 172.20.0.1 --- 0x9
  172.20.0.2            00-00-5e-00-53-99     動的
"""

LINUX_IP_NEIGH = """
192.168.0.1 dev wlan0 lladdr 00:00:5e:00:53:01 REACHABLE
192.168.0.20 dev wlan0  FAILED
192.168.0.21 dev wlan0  INCOMPLETE
192.168.0.4 dev wlan0 lladdr 7a:00:00:00:00:04 STALE
fe80::1 dev wlan0 lladdr 00:00:5e:00:53:01 router REACHABLE
"""

PROC_NET_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x2         00:00:5e:00:53:01     *        wlan0
192.168.0.30     0x1         0x0         00:00:00:00:00:00     *        wlan0
"""

MACOS = """
? (192.168.0.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]
? (192.168.0.4) at 7a:0:0:0:0:4 on en0 ifscope [ethernet]
? (192.168.0.40) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
"""

EXPECTED = {"192.168.0.1": "00:00:5e:00:53:01", "192.168.0.4": "7a:00:00:00:00:04"}


def test_windows_japanese_arp_table():
    assert parse_arp_output(WINDOWS_JA, "192.168.0.0/24") == EXPECTED


def test_windows_arp_without_network_filter_keeps_other_interfaces_but_not_multicast():
    found = parse_arp_output(WINDOWS_JA)
    assert found["172.20.0.2"] == "00:00:5e:00:53:99"
    assert "224.0.0.22" not in found
    assert "192.168.0.255" not in found


def test_linux_ip_neigh():
    assert parse_arp_output(LINUX_IP_NEIGH, "192.168.0.0/24") == EXPECTED


def test_proc_net_arp_skips_incomplete_zero_mac():
    assert parse_arp_output(PROC_NET_ARP, "192.168.0.0/24") == {"192.168.0.1": "00:00:5e:00:53:01"}


def test_macos_arp_restores_leading_zeros():
    assert parse_arp_output(MACOS, "192.168.0.0/24") == EXPECTED


def test_hosts_in_normal_network():
    hosts, warning = hosts_in("192.168.0.0/24", "192.168.0.9")
    assert len(hosts) == 254
    assert hosts[0] == "192.168.0.1" and hosts[-1] == "192.168.0.254"
    assert warning is None


def test_hosts_in_too_wide_network_falls_back_to_24():
    hosts, warning = hosts_in("10.0.0.0/8", "10.1.2.3")
    assert len(hosts) == 254
    assert hosts[0] == "10.1.2.1"
    assert warning and "10.1.2.0/24" in warning


def test_parse_ping_lines():
    text = "192.168.0.1 64\nnoise line\n192.168.0.9 128\n192.168.0.5 0\n"
    assert parse_ping_lines(text) == {"192.168.0.1": 64, "192.168.0.9": 128, "192.168.0.5": None}
