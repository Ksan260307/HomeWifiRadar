import struct

import pytest

from homewifiradar import dnswire


def rr(name: bytes, rtype: int, rdata: bytes, rclass: int = 0x8001, ttl: int = 120) -> bytes:
    return name + struct.pack(">HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def test_build_query_asks_for_unicast_answer():
    query = dnswire.build_query("_services._dns-sd._udp.local", dnswire.TYPE_PTR, txid=7)
    assert query[:2] == b"\x00\x07"
    assert query[-4:] == b"\x00\x0c\x80\x01"
    parsed = dnswire.parse_message(query)
    assert parsed.questions == [("_services._dns-sd._udp.local", dnswire.TYPE_PTR, 0x8001)]


def test_parse_response_with_compression_pointers():
    header = struct.pack(">HHHHHH", 0x1234, 0x8400, 0, 1, 0, 3)
    ptr_name = dnswire.encode_name("4.0.168.192.in-addr.arpa")
    host = dnswire.encode_name("Test-Phone.local")
    host_offset = len(header) + len(ptr_name) + 10  # 回答の rdata（＝ホスト名）が始まる位置
    answer = rr(ptr_name, dnswire.TYPE_PTR, host)
    a_record = rr(struct.pack(">H", 0xC000 | host_offset), dnswire.TYPE_A, bytes([192, 168, 0, 4]))
    local_offset = host_offset + 1 + len("Test-Phone")  # "local" の位置
    info_name = b"\x0aTest-Phone\x0c_device-info\x04_tcp" + struct.pack(">H", 0xC000 | local_offset)
    txt = rr(info_name, dnswire.TYPE_TXT, b"\x0cmodel=J000AP\x0aosxvers=1x")
    srv = rr(info_name, dnswire.TYPE_SRV, struct.pack(">HHH", 0, 0, 7000) + host)

    message = dnswire.parse_message(header + answer + a_record + txt + srv)
    assert message.txid == 0x1234
    assert message.answers[0].name == "4.0.168.192.in-addr.arpa"
    assert message.answers[0].data == "Test-Phone.local"
    assert message.answers[0].rclass == 1  # キャッシュ消去ビットは落とす
    assert (message.additionals[0].name, message.additionals[0].data) == ("Test-Phone.local", "192.168.0.4")
    assert message.additionals[1].name == "Test-Phone._device-info._tcp.local"
    assert message.additionals[1].data == ["model=J000AP", "osxvers=1x"]
    assert message.additionals[2].data == (0, 0, 7000, "Test-Phone.local")
    assert len(message.records) == 4


def test_too_short_packet():
    with pytest.raises(dnswire.DnsError):
        dnswire.parse_message(b"\x00" * 5)


def test_pointer_loop_is_rejected():
    header = struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0)
    with pytest.raises(dnswire.DnsError):
        dnswire.parse_message(header + b"\xc0\x0c" + b"\x00" * 10)


def test_truncated_record_is_rejected():
    header = struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0)
    with pytest.raises(dnswire.DnsError):
        dnswire.parse_message(header + b"\x00" + b"\x00\x01\x00")


def test_rdata_longer_than_packet_is_rejected():
    header = struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0)
    record = b"\x00" + struct.pack(">HHIH", dnswire.TYPE_A, 1, 0, 50) + b"\x01\x02"
    with pytest.raises(dnswire.DnsError):
        dnswire.parse_message(header + record)


def test_label_too_long():
    with pytest.raises(dnswire.DnsError):
        dnswire.encode_name("a" * 64 + ".local")
