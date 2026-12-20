"""DNS / mDNS のパケットを組み立て・読み取る（外部ライブラリなし）。

ネットワークから届くデータは信用せず、長さや圧縮ポインタの不正はすべて DnsError にする。
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

TYPE_A = 1
TYPE_PTR = 12
TYPE_HINFO = 13
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
TYPE_ANY = 255

MAX_POINTER_HOPS = 64
MAX_LABELS = 128
MAX_RECORDS = 512


class DnsError(ValueError):
    """パケットが壊れている・読めない。"""


@dataclass
class Record:
    name: str
    rtype: int
    rclass: int
    ttl: int
    data: object


@dataclass
class Message:
    txid: int
    flags: int
    questions: list[tuple[str, int, int]] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authorities: list[Record] = field(default_factory=list)
    additionals: list[Record] = field(default_factory=list)

    @property
    def records(self) -> list[Record]:
        return self.answers + self.authorities + self.additionals


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("utf-8")
        if len(raw) > 63:
            raise DnsError("名前の区切り 1 つが長すぎます")
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > 255:
        raise DnsError("名前が長すぎます")
    return bytes(out)


def build_query(name: str, qtype: int, *, txid: int = 0, unicast_response: bool = True) -> bytes:
    """問い合わせを 1 つ作る。mDNS では unicast_response で「直接返事して」と頼む。"""
    header = struct.pack(">HHHHHH", txid & 0xFFFF, 0, 1, 0, 0, 0)
    qclass = 0x8001 if unicast_response else 0x0001
    return header + encode_name(name) + struct.pack(">HH", qtype, qclass)


def read_name(buf: bytes, offset: int) -> tuple[str, int]:
    """offset から名前を読み、(名前, 次の位置) を返す。圧縮ポインタにも対応。"""
    labels: list[str] = []
    position = offset
    end_offset: int | None = None
    hops = 0
    while True:
        if position >= len(buf):
            raise DnsError("名前が途中で切れています")
        length = buf[position]
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(buf):
                raise DnsError("圧縮ポインタが途中で切れています")
            pointer = ((length & 0x3F) << 8) | buf[position + 1]
            if end_offset is None:
                end_offset = position + 2
            hops += 1
            if hops > MAX_POINTER_HOPS or pointer >= len(buf):
                raise DnsError("圧縮ポインタが不正です")
            position = pointer
            continue
        if length & 0xC0:
            raise DnsError("対応していない名前の形です")
        position += 1
        if length == 0:
            break
        if position + length > len(buf):
            raise DnsError("名前が途中で切れています")
        labels.append(buf[position : position + length].decode("utf-8", errors="replace"))
        position += length
        if len(labels) > MAX_LABELS:
            raise DnsError("名前の区切りが多すぎます")
    return ".".join(labels), (end_offset if end_offset is not None else position)


def _decode_rdata(buf: bytes, start: int, end: int, rtype: int) -> object:
    try:
        if rtype == TYPE_A and end - start == 4:
            return ".".join(str(b) for b in buf[start:end])
        if rtype == TYPE_AAAA and end - start == 16:
            return str(ipaddress.IPv6Address(bytes(buf[start:end])))
        if rtype == TYPE_PTR:
            return read_name(buf, start)[0]
        if rtype == TYPE_SRV and end - start >= 7:
            priority, weight, port = struct.unpack_from(">HHH", buf, start)
            return (priority, weight, port, read_name(buf, start + 6)[0])
        if rtype == TYPE_TXT:
            strings: list[str] = []
            position = start
            while position < end:
                length = buf[position]
                position += 1
                if position + length > end:
                    break
                strings.append(buf[position : position + length].decode("utf-8", errors="replace"))
                position += length
            return strings
    except (DnsError, struct.error):
        pass
    return bytes(buf[start:end])


def _read_record(buf: bytes, position: int) -> tuple[Record, int]:
    name, position = read_name(buf, position)
    if position + 10 > len(buf):
        raise DnsError("レコードが途中で切れています")
    rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", buf, position)
    position += 10
    end = position + rdlength
    if end > len(buf):
        raise DnsError("レコードのデータが途中で切れています")
    return Record(name, rtype, rclass & 0x7FFF, ttl, _decode_rdata(buf, position, end, rtype)), end


def parse_message(buf: bytes) -> Message:
    if len(buf) < 12:
        raise DnsError("短すぎます")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(">HHHHHH", buf, 0)
    if qdcount + ancount + nscount + arcount > MAX_RECORDS:
        raise DnsError("レコードが多すぎます")
    message = Message(txid, flags)
    position = 12
    for _ in range(qdcount):
        name, position = read_name(buf, position)
        if position + 4 > len(buf):
            raise DnsError("問い合わせが途中で切れています")
        qtype, qclass = struct.unpack_from(">HH", buf, position)
        position += 4
        message.questions.append((name, qtype, qclass))
    for count, bucket in ((ancount, message.answers), (nscount, message.authorities), (arcount, message.additionals)):
        for _ in range(count):
            record, position = _read_record(buf, position)
            bucket.append(record)
    return message
