"""同じネットワークにいる機器を見つける（ping と ARP 表）。"""

from __future__ import annotations

import ipaddress
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import util
from .macaddr import is_usable, normalize

# これより広い範囲は調べない（/22 まで）
MAX_HOSTS = 1024

_IP_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_MAC_RE = re.compile(r"(?<![0-9A-Fa-f:\-])((?:[0-9A-Fa-f]{1,2}[:\-]){5}[0-9A-Fa-f]{1,2})(?![0-9A-Fa-f:\-])")
_TTL_RE = re.compile(r"ttl[=:]\s*(\d+)", re.I)


def hosts_in(network: str, local_ip: str) -> tuple[list[str], str | None]:
    """調べるアドレスの一覧。範囲が広すぎるときは /24 に絞って注意文も返す。"""
    net = ipaddress.IPv4Network(network, strict=False)
    warning = None
    if net.num_addresses - 2 > MAX_HOSTS:
        net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        warning = f"ネットワーク {network} は広すぎるため、{net} だけを調べました"
    return [str(host) for host in net.hosts()], warning


def parse_arp_output(text: str, network: str | None = None) -> dict[str, str]:
    """ARP 表（Windows の arp -a / Linux の ip neigh・/proc/net/arp / macOS の arp -an）を読む。

    戻り値は {IP: MAC}。未解決・ブロードキャスト・マルチキャストは除く。
    """
    net = ipaddress.IPv4Network(network, strict=False) if network else None
    found: dict[str, str] = {}
    for line in text.splitlines():
        lowered = line.lower()
        if "incomplete" in lowered or "failed" in lowered:
            continue
        ip_match = _IP_RE.search(line)
        mac_match = _MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        try:
            address = ipaddress.IPv4Address(ip_match.group(1))
        except ValueError:
            continue
        if net is not None:
            if address not in net or address in (net.network_address, net.broadcast_address):
                continue
        mac = normalize(mac_match.group(1))
        if not is_usable(mac):
            continue
        found[str(address)] = mac  # type: ignore[assignment]
    return found


def read_arp_table(network: str | None = None) -> dict[str, str]:
    """この PC の ARP 表（最近やりとりした機器の IP と MAC の対応）を読む。"""
    if sys.platform == "win32":
        text = util.run(["arp", "-a"])
    elif sys.platform == "darwin":
        text = util.run(["arp", "-an"])
    else:
        text = util.run(["ip", "neigh", "show"])
        if not text.strip():
            try:
                text = Path("/proc/net/arp").read_text(encoding="ascii", errors="replace")
            except OSError:
                text = ""
    return parse_arp_output(text, network)


def nudge_arp(hosts: list[str]) -> None:
    """各アドレスへ小さな UDP を 1 つずつ送り、ping に答えない機器も ARP 表に載るようにする。"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return
    with sock:
        sock.setblocking(False)
        for ip in hosts:
            try:
                sock.sendto(b"\x00", (ip, 9))  # 9 番は「捨てる」ためのポート
            except OSError:
                pass


_PS_PING = r"""
$ips = $env:HWR_HOSTS -split ','
$timeout = [int]$env:HWR_TIMEOUT
$tasks = New-Object 'System.Collections.Generic.List[object]'
foreach ($ip in $ips) {
  $p = New-Object System.Net.NetworkInformation.Ping
  $tasks.Add([pscustomobject]@{ ip = $ip; task = $p.SendPingAsync($ip, $timeout) })
}
try { [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($tasks | ForEach-Object { $_.task })) } catch { }
foreach ($t in $tasks) {
  if ($t.task.Status -eq 'RanToCompletion' -and $t.task.Result.Status -eq 'Success') {
    $ttl = 0
    if ($t.task.Result.Options) { $ttl = $t.task.Result.Options.Ttl }
    Write-Output ("{0} {1}" -f $t.ip, $ttl)
  }
}
"""


def parse_ping_lines(text: str) -> dict[str, int | None]:
    """「IP TTL」の行を読む（PowerShell の一括 ping の出力）。"""
    result: dict[str, int | None] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2 or not _IP_RE.fullmatch(parts[0]):
            continue
        ttl = int(parts[1]) if parts[1].isdigit() else 0
        result[parts[0]] = ttl or None
    return result


def _ping_command(ip: str, timeout_ms: int) -> list[str]:
    if sys.platform == "win32":
        return ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    if sys.platform == "darwin":
        return ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]


def _ping_each(hosts: list[str], timeout_ms: int) -> dict[str, int | None]:
    def one(ip: str) -> tuple[str, int | None, bool]:
        out = util.run(_ping_command(ip, timeout_ms), timeout=timeout_ms / 1000 + 3)
        match = _TTL_RE.search(out)
        return ip, (int(match.group(1)) if match else None), bool(match)

    result: dict[str, int | None] = {}
    with ThreadPoolExecutor(max_workers=64) as pool:
        for ip, ttl, ok in pool.map(one, hosts):
            if ok:
                result[ip] = ttl
    return result


def ping_sweep(hosts: list[str], timeout_ms: int = 1000) -> dict[str, int | None]:
    """全アドレスへ同時に ping を送り、答えた機器の {IP: TTL} を返す。"""
    if not hosts:
        return {}
    if sys.platform == "win32":
        out = util.powershell(
            _PS_PING,
            timeout=timeout_ms / 1000 + 30,
            env_extra={"HWR_HOSTS": ",".join(hosts), "HWR_TIMEOUT": str(timeout_ms)},
        )
        result = parse_ping_lines(out)
        if result:
            return result
    return _ping_each(hosts, timeout_ms)
