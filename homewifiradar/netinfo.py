"""この PC のネットワーク（IP・範囲・ゲートウェイ・Wi-Fi の状態）を調べる。"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import sys
from dataclasses import asdict, dataclass

from . import util
from .macaddr import normalize


class NetworkError(RuntimeError):
    """ネットワークの情報が取れなかった。"""


@dataclass
class NetworkInfo:
    ip: str
    prefix: int
    gateway: str | None
    mac: str | None
    interface: str | None
    network: str
    guessed: bool = False  # 範囲やゲートウェイを推測で埋めたとき True

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class WifiLink:
    """この PC 自身の Wi-Fi 接続（PC 側から見た電波）。"""

    ssid: str | None = None
    signal_percent: int | None = None
    rssi: int | None = None
    band: str | None = None
    channel: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def local_ipv4() -> str | None:
    """外へ出るときに使われる IPv4 アドレス（実際には何も送らない）。"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("0."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return None


def _network_of(ip: str, prefix: int) -> str:
    return str(ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False))


# Get-NetIPConfiguration は数秒かかるので、.NET の NetworkInterface を直接使う（1 秒ほどで済む）
_PS_NETINFO = r"""
$ip = $env:HWR_LOCAL_IP
foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
  if ($nic.OperationalStatus -ne 'Up') { continue }
  $props = $nic.GetIPProperties()
  foreach ($ua in $props.UnicastAddresses) {
    if ($ua.Address.AddressFamily -eq 'InterNetwork' -and $ua.Address.ToString() -eq $ip) {
      $gw = $props.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
      $gwip = $null
      if ($gw) { $gwip = $gw.Address.ToString() }
      [pscustomobject]@{
        alias   = [string]$nic.Name
        ip      = $ip
        prefix  = [int]$ua.PrefixLength
        gateway = $gwip
        mac     = $nic.GetPhysicalAddress().ToString()
      } | ConvertTo-Json -Compress
      return
    }
  }
}
"""


def _detect_windows(ip: str) -> NetworkInfo | None:
    out = util.powershell(_PS_NETINFO, env_extra={"HWR_LOCAL_IP": ip})
    try:
        data = json.loads(out.strip() or "null")
    except ValueError:
        return None
    if not isinstance(data, dict) or not data.get("ip"):
        return None
    prefix = int(data.get("prefix") or 24)
    return NetworkInfo(
        ip=data["ip"],
        prefix=prefix,
        gateway=data.get("gateway") or None,
        mac=normalize(data.get("mac")),
        interface=data.get("alias") or None,
        network=_network_of(data["ip"], prefix),
    )


def _detect_linux(ip: str) -> NetworkInfo | None:
    try:
        interfaces = json.loads(util.run(["ip", "-j", "-4", "addr", "show"]) or "[]")
    except ValueError:
        return None
    found = None
    for iface in interfaces:
        for addr in iface.get("addr_info", []):
            if addr.get("local") == ip:
                found = (iface.get("ifname"), int(addr.get("prefixlen") or 24), iface.get("address"))
    if not found:
        return None
    gateway = None
    try:
        routes = json.loads(util.run(["ip", "-j", "route", "show", "default"]) or "[]")
        for route in routes:
            if route.get("gateway"):
                gateway = route["gateway"]
                break
    except ValueError:
        pass
    name, prefix, mac = found
    return NetworkInfo(ip, prefix, gateway, normalize(mac), name, _network_of(ip, prefix))


def _detect_macos(ip: str) -> NetworkInfo | None:
    route = util.run(["route", "-n", "get", "default"])
    gateway = re.search(r"gateway:\s*(\S+)", route)
    interface = re.search(r"interface:\s*(\S+)", route)
    if not interface:
        return None
    config = util.run(["ifconfig", interface.group(1)])
    inet = re.search(r"inet\s+(\S+)\s+netmask\s+(0x[0-9a-fA-F]+)", config)
    ether = re.search(r"ether\s+(\S+)", config)
    if not inet or inet.group(1) != ip:
        return None
    prefix = bin(int(inet.group(2), 16)).count("1")
    return NetworkInfo(
        ip,
        prefix,
        gateway.group(1) if gateway else None,
        normalize(ether.group(1)) if ether else None,
        interface.group(1),
        _network_of(ip, prefix),
    )


def detect(subnet: str | None = None) -> NetworkInfo:
    """この PC がつながっているネットワークを調べる。subnet を渡すと調べる範囲だけ差し替える。"""
    ip = local_ipv4()
    if not ip:
        raise NetworkError("ネットワークにつながっていないようです（IPv4 アドレスが見つかりません）")
    if sys.platform == "win32":
        info = _detect_windows(ip)
    elif sys.platform == "darwin":
        info = _detect_macos(ip)
    else:
        info = _detect_linux(ip)
    if info is None:
        octets = ip.split(".")
        info = NetworkInfo(
            ip=ip,
            prefix=24,
            gateway=".".join(octets[:3] + ["1"]),
            mac=None,
            interface=None,
            network=_network_of(ip, 24),
            guessed=True,
        )
    if subnet:
        info.network = str(ipaddress.IPv4Network(subnet, strict=False))
    return info


def parse_netsh_wlan(text: str) -> WifiLink | None:
    """`netsh wlan show interfaces` の出力を読む（英語・日本語の表示に対応）。"""

    def grab(pattern: str) -> str | None:
        match = re.search(pattern, text, re.M | re.I)
        return match.group(1).strip() if match else None

    ssid = grab(r"^\s*SSID\s*:\s*(.+?)\s*$")
    if not ssid:
        return None
    signal = grab(r"^\s*(?:Signal|シグナル)\s*:\s*(\d+)\s*%")
    rssi = grab(r"^\s*RSSI\s*:\s*(-?\d+)")
    band = grab(r"^\s*(?:Band|バンド|周波数帯)\s*:\s*(.+?)\s*$")
    channel = grab(r"^\s*(?:Channel|チャネル|チャンネル)\s*:\s*(\d+)")
    return WifiLink(
        ssid=ssid,
        signal_percent=int(signal) if signal else None,
        rssi=int(rssi) if rssi else None,
        band=band,
        channel=int(channel) if channel else None,
    )


def parse_nmcli(text: str) -> WifiLink | None:
    """`nmcli -t -f ACTIVE,SSID,SIGNAL,FREQ,CHAN dev wifi` の出力を読む。"""
    for line in text.splitlines():
        fields = [f.replace("\\:", ":") for f in re.split(r"(?<!\\):", line)]
        if len(fields) >= 5 and fields[0] in ("yes", "はい"):
            freq = re.search(r"(\d+)", fields[3])
            band = None
            if freq:
                mhz = int(freq.group(1))
                band = "2.4 GHz" if mhz < 3000 else "5 GHz" if mhz < 5925 else "6 GHz"
            return WifiLink(
                ssid=fields[1] or None,
                signal_percent=int(fields[2]) if fields[2].isdigit() else None,
                band=band,
                channel=int(fields[4]) if fields[4].isdigit() else None,
            )
    return None


def wifi_link() -> WifiLink | None:
    """この PC の Wi-Fi 接続の様子。取れなければ None。"""
    if sys.platform == "win32":
        return parse_netsh_wlan(util.run(["netsh", "wlan", "show", "interfaces"]))
    if sys.platform.startswith("linux"):
        return parse_nmcli(util.run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,FREQ,CHAN", "dev", "wifi"]))
    return None
