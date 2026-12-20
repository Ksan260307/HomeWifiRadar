"""ネットワークをひと回り調べて、機器の一覧を作る。

1. この PC のネットワーク（範囲・ゲートウェイ）を調べる
2. 範囲内の全アドレスへ ping と小さな UDP を送り、ARP 表から IP と MAC の対応を集める
3. 見つけた機器に mDNS・NetBIOS・DNS・TCP ポートで名前や種類の手がかりを尋ねる
4. （設定されていれば）ルーターから無線の接続一覧と電波の強さを読み、MAC で突き合わせる
5. 手がかりから機器の種類を推定する
"""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from typing import Callable

from . import discovery, netinfo, probes
from .classify import classify
from .macaddr import OuiDatabase, is_randomized
from .model import Device, WirelessClient
from .nearby import DEFAULT_WINDOW_DB, similar_signal
from .routers.base import RouterClient, RouterError

Progress = Callable[[str, str], None]

# 名前や種類の問い合わせにかける時間の上限（秒）
PROBE_DEADLINE = 12.0


@dataclass
class ScanOptions:
    subnet: str | None = None
    ping_timeout_ms: int = 1000
    names: bool = True
    ports: bool = True
    router: RouterClient | None = None


@dataclass
class ScanResult:
    started_at: float
    finished_at: float
    network: netinfo.NetworkInfo
    wifi: netinfo.WifiLink | None
    devices: list[Device]
    router: dict | None = None
    warnings: list[str] = field(default_factory=list)

    def find(self, text: str) -> list[Device]:
        """名前・IP・MAC に text を含む機器。"""
        needle = text.lower()
        found = []
        for device in self.devices:
            values = [device.display_name, device.ip, device.mac, *device.names.values()]
            if any(needle in (value or "").lower() for value in values):
                found.append(device)
        return found

    def to_dict(self, *, near_window_db: int = DEFAULT_WINDOW_DB) -> dict:
        devices = []
        for device in self.devices:
            item = device.to_dict()
            item["similar"] = [
                {"key": other.key, "diff": diff}
                for other, diff in similar_signal(self.devices, device, near_window_db)
            ]
            devices.append(item)
        return {
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration": round(self.finished_at - self.started_at, 1),
            "network": self.network.to_dict(),
            "wifi": self.wifi.to_dict() if self.wifi else None,
            "router": self.router,
            "warnings": list(self.warnings),
            "near_window_db": near_window_db,
            "devices": devices,
        }


def _probe_all(devices: list[Device], options: ScanOptions, deadline: float = PROBE_DEADLINE) -> None:
    pool = ThreadPoolExecutor(max_workers=128)
    jobs = {}
    try:
        for device in devices:
            ip = device.ip
            if not ip:
                continue
            if options.names:
                jobs[pool.submit(probes.mdns_lookup, ip)] = (device, "mdns")
                jobs[pool.submit(probes.netbios_lookup, ip)] = (device, "netbios")
                jobs[pool.submit(probes.reverse_dns, ip)] = (device, "dns")
            if options.ports:
                for port in probes.PROBE_PORTS:
                    jobs[pool.submit(probes.port_open, ip, port)] = (device, port)
        try:
            for future in as_completed(jobs, timeout=deadline):
                device, what = jobs[future]
                try:
                    value = future.result()
                except Exception:  # 1 つの問い合わせの失敗で全体を止めない
                    continue
                if not value:
                    continue
                if what == "mdns":
                    if value.hostname:
                        device.names["mdns"] = value.hostname
                    device.mdns_services = list(value.services)
                    device.model = value.model
                elif what == "netbios":
                    if value.name:
                        device.names["netbios"] = value.name
                elif what == "dns":
                    device.names["dns"] = value
                else:
                    device.open_ports.append(what)
        except FuturesTimeout:
            pass  # 時間内に返事がなかった問い合わせはあきらめる（名前の逆引きが長引くことがある）
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for device in devices:
        device.open_ports.sort()


def _attach_router(devices: dict[str, Device], clients: list[WirelessClient], oui: OuiDatabase) -> None:
    by_mac: dict[str, list[Device]] = {}
    for device in devices.values():
        if device.mac:
            by_mac.setdefault(device.mac, []).append(device)
    for client in clients:
        matched = by_mac.get(client.mac)
        if not matched:
            device = Device(ip=None, mac=client.mac)
            device.randomized_mac = is_randomized(client.mac)
            device.vendor = oui.lookup(client.mac)
            device.notes.append("ルーターの無線一覧にはあるが、この PC からの呼びかけには応答がなかった（スリープ中など）")
            devices[f"mac:{client.mac}"] = device
            matched = [device]
        for device in matched:
            device.wireless = client
            if client.hostname:
                device.names["router"] = client.hostname
            if client.comment:
                device.names["comment"] = client.comment
    wireless = {client.mac for client in clients}
    for device in devices.values():
        if device.ip and device.mac and device.mac not in wireless and not device.is_gateway:
            device.notes.append("ルーターの無線一覧に無い（有線でつながっているか、メッシュ中継機の先にいる）")


def _sort_key(device: Device):
    if device.ip:
        return (0, int(ipaddress.IPv4Address(device.ip)), "")
    return (1, 0, device.display_name.lower())


def scan(
    options: ScanOptions | None = None,
    *,
    progress: Progress | None = None,
    oui: OuiDatabase | None = None,
) -> ScanResult:
    options = options or ScanOptions()
    report = progress or (lambda phase, message: None)
    oui = oui if oui is not None else OuiDatabase.load()
    started = time.time()
    warnings: list[str] = []

    report("prepare", "この PC のネットワークを調べています")
    net = netinfo.detect(options.subnet)
    wifi = netinfo.wifi_link()
    if net.guessed:
        warnings.append("ネットワークの範囲を調べられなかったため、/24 と仮定して調べました")
    hosts, warning = discovery.hosts_in(net.network, net.ip)
    if warning:
        warnings.append(warning)

    router = options.router
    if router is not None and not router.host:
        router.host = net.gateway or router.default_host

    router_status = None
    clients: list[WirelessClient] = []
    with ThreadPoolExecutor(max_workers=1) as router_pool:
        router_job = router_pool.submit(router.fetch_wireless_clients) if router else None

        report("ping", f"{len(hosts)} 個のアドレスに呼びかけています")
        discovery.nudge_arp(hosts)
        ttls = discovery.ping_sweep(hosts, options.ping_timeout_ms)
        report("arp", "応答した機器のアドレスを集めています")
        time.sleep(0.3)  # UDP で呼びかけた分の ARP 解決を少し待つ
        arp = discovery.read_arp_table(net.network)

        if router_job is not None and router is not None:
            report("router", "ルーターに電波の強さを問い合わせています")
            base = {"type": router.kind, "label": router.label, "host": router.host}
            try:
                clients = router_job.result()
                router_status = {
                    **base,
                    "ok": True,
                    "count": len(clients),
                    "message": f"ルーターから {len(clients)} 台分の電波の強さを読み取りました",
                }
            except RouterError as err:
                router_status = {**base, "ok": False, "count": 0, "message": str(err)}
            except Exception as err:  # 想定外の失敗でも一覧は出す
                router_status = {**base, "ok": False, "count": 0, "message": f"ルーターの読み取りに失敗しました: {err}"}

    network = ipaddress.IPv4Network(net.network, strict=False)
    addresses = {ip for ip in (set(ttls) | set(arp) | {net.ip}) if ipaddress.IPv4Address(ip) in network}
    devices: dict[str, Device] = {}
    for ip in addresses:
        mac = net.mac if ip == net.ip else arp.get(ip)
        device = Device(ip=ip, mac=mac)
        device.is_self = ip == net.ip
        device.is_gateway = ip == net.gateway
        device.responded_ping = ip in ttls
        device.ttl = ttls.get(ip)
        device.in_arp = ip in arp
        if mac:
            device.randomized_mac = is_randomized(mac)
            device.vendor = oui.lookup(mac)
        if device.is_self:
            device.names["dns"] = socket.gethostname()
        devices[ip] = device

    targets = [d for d in devices.values() if not d.is_self]
    if options.names or options.ports:
        report("names", f"{len(targets)} 台の機器に名前や種類を問い合わせています")
        _probe_all(targets, options)

    if clients:
        _attach_router(devices, clients, oui)

    for device in devices.values():
        classify(device)

    ordered = sorted(devices.values(), key=_sort_key)
    report("done", f"{len(ordered)} 台見つかりました")
    return ScanResult(
        started_at=started,
        finished_at=time.time(),
        network=net,
        wifi=wifi,
        devices=ordered,
        router=router_status,
        warnings=warnings,
    )
