"""見つけた機器に、名前や種類の手がかりを問い合わせる（mDNS・NetBIOS・DNS・TCP ポート）。"""

from __future__ import annotations

import random
import socket
import struct
import time
from dataclasses import dataclass, field

from . import dnswire

MDNS_PORT = 5353
NETBIOS_PORT = 137

# 開いているかだけを確かめるポートと、その意味
PROBE_PORTS: dict[int, str] = {
    62078: "iPhone / iPad の同期ポート",
    8008: "Google Cast",
    8009: "Google Cast",
    5555: "Android のデバッグ接続（ADB）",
    9100: "プリンター（RAW 印刷）",
    631: "プリンター（IPP 印刷）",
    554: "映像配信（RTSP・カメラなど）",
    445: "ファイル共有（SMB）",
    3389: "リモートデスクトップ",
    548: "Mac のファイル共有（AFP）",
    7000: "AirPlay",
    80: "Web の管理画面（HTTP）",
    443: "Web の管理画面（HTTPS）",
    22: "SSH",
}


def reverse_pointer(ip: str) -> str:
    """192.168.0.4 → 4.0.168.192.in-addr.arpa"""
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def _strip_local(name: str) -> str:
    name = name.rstrip(".")
    return name[:-6] if name.lower().endswith(".local") else name


# ---------------------------------------------------------------- mDNS


@dataclass
class MdnsInfo:
    hostname: str | None = None
    services: list[str] = field(default_factory=list)
    model: str | None = None


def mdns_query(
    ip: str, name: str, qtype: int, *, timeout: float = 1.2, port: int = MDNS_PORT
) -> list[dnswire.Record]:
    """機器の mDNS（5353 番）へ直接問い合わせ、返ってきたレコードを返す。"""
    packet = dnswire.build_query(name, qtype, txid=random.randint(1, 0xFFFF), unicast_response=True)
    records: list[dnswire.Record] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(packet, (ip, port))
            deadline = time.monotonic() + timeout
            while not records:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, address = sock.recvfrom(9000)
                except socket.timeout:
                    break
                if address[0] != ip:
                    continue
                try:
                    records.extend(dnswire.parse_message(data).records)
                except dnswire.DnsError:
                    continue
    except OSError:
        # Windows では閉じたポートへ送ると次の受信が ConnectionResetError になる（＝応答なし）
        pass
    return records


def _absorb(info: MdnsInfo, records: list[dnswire.Record], ip: str) -> None:
    pointer = reverse_pointer(ip).lower()
    a_names: list[str] = []
    for record in records:
        name = record.name.lower().rstrip(".")
        if record.rtype == dnswire.TYPE_PTR and isinstance(record.data, str):
            if name == pointer and not info.hostname:
                info.hostname = _strip_local(record.data)
            elif name == "_services._dns-sd._udp.local":
                service = _strip_local(record.data)
                if service and service not in info.services:
                    info.services.append(service)
        elif record.rtype == dnswire.TYPE_TXT and "_device-info._tcp" in name and isinstance(record.data, list):
            for item in record.data:
                if item.lower().startswith("model=") and not info.model:
                    info.model = item[6:] or None
        elif record.rtype == dnswire.TYPE_A and record.data == ip:
            a_names.append(_strip_local(record.name))
    if not info.hostname and a_names:
        info.hostname = a_names[0]


def mdns_lookup(ip: str, *, timeout: float = 2.0, port: int = MDNS_PORT) -> MdnsInfo | None:
    """mDNS で名前・公開サービス・機種情報を尋ねる。何も分からなければ None。"""
    info = MdnsInfo()
    _absorb(info, mdns_query(ip, reverse_pointer(ip), dnswire.TYPE_PTR, timeout=timeout, port=port), ip)
    _absorb(
        info,
        mdns_query(ip, "_services._dns-sd._udp.local", dnswire.TYPE_PTR, timeout=timeout, port=port),
        ip,
    )
    if not info.hostname and not info.services and not info.model:
        return None
    return info


# ---------------------------------------------------------------- NetBIOS

# 「*」を NetBIOS の決まりで符号化したもの（ノード状態の問い合わせに使う）
_NBSTAT_NAME = "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
_TYPE_NBSTAT = 0x21


@dataclass
class NetbiosInfo:
    name: str | None
    workgroup: str | None


def build_netbios_query(txid: int) -> bytes:
    header = struct.pack(">HHHHHH", txid & 0xFFFF, 0, 1, 0, 0, 0)
    return header + dnswire.encode_name(_NBSTAT_NAME) + struct.pack(">HH", _TYPE_NBSTAT, 1)


def _decode_netbios(raw: bytes) -> str:
    raw = raw.rstrip(b"\x00 ")
    for encoding in ("ascii", "cp932"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1")


def parse_netbios_response(buf: bytes) -> NetbiosInfo | None:
    """ノード状態の応答から、コンピューター名とワークグループ名を取り出す。"""
    try:
        if len(buf) < 12:
            return None
        _, _, qdcount, ancount, _, _ = struct.unpack_from(">HHHHHH", buf, 0)
        if ancount < 1:
            return None
        position = 12
        for _ in range(qdcount):
            _, position = dnswire.read_name(buf, position)
            position += 4
        _, position = dnswire.read_name(buf, position)
        rtype, _, _, rdlength = struct.unpack_from(">HHIH", buf, position)
        position += 10
        if rtype != _TYPE_NBSTAT or rdlength < 1 or position + rdlength > len(buf):
            return None
        count = buf[position]
        position += 1
        computer = workgroup = None
        for _ in range(count):
            if position + 18 > len(buf):
                break
            raw = bytes(buf[position : position + 15])
            suffix = buf[position + 15]
            flags = struct.unpack_from(">H", buf, position + 16)[0]
            position += 18
            name = _decode_netbios(raw).strip()
            if not name:
                continue
            is_group = bool(flags & 0x8000)
            if suffix in (0x00, 0x20) and not is_group and not computer:
                computer = name
            elif suffix == 0x00 and is_group and not workgroup:
                workgroup = name
        if not computer and not workgroup:
            return None
        return NetbiosInfo(computer, workgroup)
    except (struct.error, dnswire.DnsError):
        return None


def netbios_lookup(ip: str, *, timeout: float = 1.0, port: int = NETBIOS_PORT) -> NetbiosInfo | None:
    """Windows PC などが答える NetBIOS 名を尋ねる。"""
    txid = random.randint(1, 0xFFFF)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(build_netbios_query(txid), (ip, port))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                data, address = sock.recvfrom(4096)
                if address[0] != ip or len(data) < 2 or struct.unpack_from(">H", data)[0] != txid:
                    continue
                return parse_netbios_response(data)
    except OSError:
        return None
    return None


# ---------------------------------------------------------------- DNS・ポート


def reverse_dns(ip: str) -> str | None:
    """OS の名前解決で IP から名前を引く（ルーターの DNS が知っていれば名前が返る）。"""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None
    if not name or name == ip:
        return None
    return name


def port_open(ip: str, port: int, *, timeout: float = 1.2) -> bool:
    """TCP でつながるかだけを確かめる（何も送らずすぐ閉じる）。"""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False
