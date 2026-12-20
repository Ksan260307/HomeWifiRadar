import http.client
import json
import threading
import time

import pytest

from homewifiradar.macaddr import OuiDatabase
from homewifiradar.model import Device, WirelessClient
from homewifiradar.netinfo import NetworkInfo
from homewifiradar.scanner import ScanResult
from homewifiradar.server import AppState, make_server, valid_router_host

SECRET = "secret-pass-123"


class FakeScanner:
    def __init__(self):
        self.calls = []
        self.devices_per_call = [
            ["00:00:5e:00:53:01", "7a:00:00:00:00:04"],
            ["00:00:5e:00:53:01", "00:00:5e:00:53:07"],
        ]

    def __call__(self, options, progress=None, oui=None):
        self.calls.append(options)
        if progress:
            progress("ping", "呼びかけています")
        macs = self.devices_per_call[min(len(self.calls) - 1, len(self.devices_per_call) - 1)]
        devices = []
        for index, mac in enumerate(macs, start=1):
            device = Device(ip=f"192.168.0.{index}", mac=mac, names={"mdns": f"device-{index}"})
            device.wireless = WirelessClient(mac=mac, rssi=-50 - index, band="5GHz")
            devices.append(device)
        net = NetworkInfo("192.168.0.9", 24, "192.168.0.1", None, "Wi-Fi", "192.168.0.0/24")
        now = time.time()
        return ScanResult(now, now, net, None, devices)


@pytest.fixture
def app():
    scanner = FakeScanner()
    state = AppState(
        scan_fn=scanner,
        oui=OuiDatabase(),
        oui_updater=lambda: 1234,
        oui_loader=lambda: OuiDatabase({"00005E": "Example"}),
    )
    httpd = make_server(0, state=state)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd, scanner
    httpd.shutdown()
    httpd.server_close()


def call(httpd, method, path, body=None, headers=None):
    port = httpd.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    sent = {"Host": f"127.0.0.1:{port}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        sent["Content-Type"] = "application/json"
    sent.update(headers or {})
    connection.request(method, path, body=data, headers=sent)
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    return response.status, {k.lower(): v for k, v in response.getheaders()}, raw


def wait_idle(httpd):
    for _ in range(100):
        _, _, raw = call(httpd, "GET", "/api/state")
        state = json.loads(raw)
        if not state["scanning"] and not state["oui_updating"]:
            return state
        time.sleep(0.05)
    raise AssertionError("終わりませんでした")


def test_static_files_and_security_headers(app):
    httpd, _ = app
    status, headers, raw = call(httpd, "GET", "/")
    assert status == 200
    assert "text/html" in headers["content-type"]
    assert "default-src 'self'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY"
    assert "HomeWifiRadar" in raw.decode("utf-8")
    assert call(httpd, "GET", "/app.js")[0] == 200
    assert call(httpd, "GET", "/style.css")[0] == 200
    assert call(httpd, "GET", "/../server.py")[0] == 404
    assert call(httpd, "GET", "/web/app.js")[0] == 404


def test_other_host_names_are_refused(app):
    httpd, _ = app
    port = httpd.server_address[1]
    assert call(httpd, "GET", "/api/state", headers={"Host": f"evil.example:{port}"})[0] == 403
    assert call(httpd, "GET", "/api/state", headers={"Host": f"localhost:{port}"})[0] == 200


def test_post_from_other_site_is_refused(app):
    httpd, scanner = app
    status, _, _ = call(httpd, "POST", "/api/scan", {}, headers={"Origin": "http://evil.example"})
    assert status == 403
    status, _, _ = call(httpd, "POST", "/api/scan", {}, headers={"Content-Type": "text/plain"})
    assert status == 415
    assert scanner.calls == []


def test_scan_then_rescan_marks_new_and_gone(app):
    httpd, _ = app
    assert call(httpd, "POST", "/api/scan", {})[0] == 202
    wait_idle(httpd)
    first = json.loads(call(httpd, "GET", "/api/result")[2])
    assert [d["display_name"] for d in first["devices"]] == ["device-1", "device-2"]
    assert not any(d["new"] for d in first["devices"])
    assert first["gone"] == []

    assert call(httpd, "POST", "/api/scan", {})[0] == 202
    wait_idle(httpd)
    second = json.loads(call(httpd, "GET", "/api/result")[2])
    assert [d["new"] for d in second["devices"]] == [False, True]
    assert [g["key"] for g in second["gone"]] == ["7a:00:00:00:00:04"]


def test_router_password_is_kept_only_in_memory(app):
    httpd, scanner = app
    router = {"type": "eo", "host": "192.168.0.1", "password": SECRET, "remember": True}
    assert call(httpd, "POST", "/api/scan", {"router": router})[0] == 202
    state = wait_idle(httpd)
    assert state["router_password_saved"] is True
    assert scanner.calls[-1].router.password == SECRET

    # 2 回目はパスワードを送らなくても、覚えたもので読む
    assert call(httpd, "POST", "/api/scan", {"router": {"type": "eo", "host": "192.168.0.1", "remember": True}})[0] == 202
    wait_idle(httpd)
    assert scanner.calls[-1].router.password == SECRET

    for path in ("/api/state", "/api/result"):
        assert SECRET not in call(httpd, "GET", path)[2].decode("utf-8")

    assert call(httpd, "POST", "/api/forget-password", {})[0] == 200
    assert wait_idle(httpd)["router_password_saved"] is False


def test_scan_without_password_warns(app):
    httpd, scanner = app
    call(httpd, "POST", "/api/scan", {"router": {"type": "eo", "host": "", "password": None}})
    wait_idle(httpd)
    result = json.loads(call(httpd, "GET", "/api/result")[2])
    assert scanner.calls[-1].router is None
    assert any("パスワード" in w for w in result["warnings"])


def test_router_host_must_be_a_home_address(app):
    httpd, scanner = app
    status, _, raw = call(httpd, "POST", "/api/scan", {"router": {"type": "eo", "host": "8.8.8.8", "password": "x"}})
    assert status == 409
    assert "家の中のアドレス" in json.loads(raw)["message"]
    assert scanner.calls == []


def test_update_oui_in_background(app):
    httpd, _ = app
    assert json.loads(call(httpd, "GET", "/api/state")[2])["oui_count"] == 0
    assert call(httpd, "POST", "/api/update-oui", {})[0] == 202
    state = wait_idle(httpd)
    assert state["oui_count"] == 1
    assert "1234" in state["oui_message"]


@pytest.mark.parametrize(
    "host, ok",
    [("192.168.0.1", True), ("10.0.0.1", True), ("172.16.5.1", True), ("8.8.8.8", False), ("127.0.0.1", False), ("router.local", False)],
)
def test_valid_router_host(host, ok):
    assert valid_router_host(host) is ok
