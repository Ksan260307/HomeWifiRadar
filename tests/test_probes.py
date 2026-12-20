import socket
import struct
import threading

from homewifiradar import dnswire, probes


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _rr(name: str, rtype: int, rdata: bytes) -> bytes:
    return dnswire.encode_name(name) + struct.pack(">HHIH", rtype, 0x8001, 120, len(rdata)) + rdata


def _udp_server(handler, count: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)

    def loop():
        for _ in range(count):
            try:
                data, address = sock.recvfrom(4096)
            except OSError:
                return
            reply = handler(data)
            if reply:
                sock.sendto(reply, address)
        sock.close()

    threading.Thread(target=loop, daemon=True).start()
    return sock.getsockname()[1]


def test_reverse_pointer():
    assert probes.reverse_pointer("192.168.0.4") == "4.0.168.192.in-addr.arpa"


def test_mdns_lookup_reads_name_services_and_model():
    def answer(data: bytes) -> bytes:
        message = dnswire.parse_message(data)
        qname = message.questions[0][0]
        if qname == "1.0.0.127.in-addr.arpa":
            body = _rr(qname, dnswire.TYPE_PTR, dnswire.encode_name("Test-Phone.local"))
            body += _rr("Test-Phone._device-info._tcp.local", dnswire.TYPE_TXT, b"\x0cmodel=J000AP")
            counts = (1, 1)
        else:
            body = _rr(qname, dnswire.TYPE_PTR, dnswire.encode_name("_companion-link._tcp.local"))
            body += _rr(qname, dnswire.TYPE_PTR, dnswire.encode_name("_airplay._tcp.local"))
            counts = (2, 0)
        return struct.pack(">HHHHHH", message.txid, 0x8400, 0, counts[0], 0, counts[1]) + body

    port = _udp_server(answer, count=2)
    info = probes.mdns_lookup("127.0.0.1", port=port, timeout=2.0)
    assert info is not None
    assert info.hostname == "Test-Phone"
    assert info.services == ["_companion-link._tcp", "_airplay._tcp"]
    assert info.model == "J000AP"


def test_mdns_lookup_without_responder_returns_none():
    assert probes.mdns_lookup("127.0.0.1", port=_free_udp_port(), timeout=0.3) is None


def _netbios_reply(txid: int, names) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x8400, 0, 1, 0, 0)
    entries = b"".join(
        name.encode("ascii").ljust(15, b" ")[:15] + bytes([suffix]) + struct.pack(">H", flags)
        for name, suffix, flags in names
    )
    rdata = bytes([len(names)]) + entries + b"\x00" * 46
    rname = dnswire.encode_name("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    return header + rname + struct.pack(">HHIH", 0x21, 1, 0, len(rdata)) + rdata


def test_parse_netbios_response():
    reply = _netbios_reply(9, [("TEST-PC", 0x00, 0x0400), ("WORKGROUP", 0x00, 0x8400), ("TEST-PC", 0x20, 0x0400)])
    info = probes.parse_netbios_response(reply)
    assert info.name == "TEST-PC"
    assert info.workgroup == "WORKGROUP"


def test_parse_netbios_response_group_only():
    info = probes.parse_netbios_response(_netbios_reply(9, [("WORKGROUP", 0x00, 0x8400)]))
    assert info.name is None and info.workgroup == "WORKGROUP"


def test_parse_netbios_response_garbage():
    assert probes.parse_netbios_response(b"\x00" * 12) is None
    assert probes.parse_netbios_response(b"\x00\x01\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\x20") is None
    assert probes.parse_netbios_response(b"") is None


def test_netbios_lookup_over_udp():
    def answer(data: bytes) -> bytes:
        txid = struct.unpack_from(">H", data)[0]
        return _netbios_reply(txid, [("TEST-PC", 0x00, 0x0400)])

    port = _udp_server(answer, count=1)
    info = probes.netbios_lookup("127.0.0.1", port=port, timeout=2.0)
    assert info is not None and info.name == "TEST-PC"


def test_port_open():
    with socket.create_server(("127.0.0.1", 0)) as server:
        assert probes.port_open("127.0.0.1", server.getsockname()[1], timeout=1.0)
    assert not probes.port_open("127.0.0.1", _free_tcp_port(), timeout=0.5)
