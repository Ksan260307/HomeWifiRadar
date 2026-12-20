import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from homewifiradar.routers import RouterAuthError, RouterError, create_router
from homewifiradar.routers.eo_hgw import EoHomeGatewayClient, parse_assoc_page

FIXTURES = Path(__file__).parent / "fixtures"
HTML = (FIXTURES / "eo_assocsta.html").read_text(encoding="utf-8")
TEXT = (FIXTURES / "eo_assocsta.txt").read_text(encoding="utf-8")

STOK = "0123456789abcdef0123456789abcdef"
COOKIE = "sysauth=feedfacecafebeef"
PASSWORD = "correct-horse"

LOGIN_PAGE = """<!DOCTYPE html><html><body><h1>ログイン画面</h1>
<form method="post"><input type="hidden" name="luci_username" value="adm"/>
<input type="password" name="luci_password" id="login_password"/></form>
<p>設定情報シートに記載のクイック設定Web初期パスワードではログインできません。</p></body></html>"""

INITIAL_PAGE = """<!DOCTYPE html><html><body><h1>ログイン画面 -初期パスワード入力-</h1>
<form method="post"><input type="password" name="luci_password"/></form></body></html>"""


def _key(client):
    return (
        client.mac, client.hostname, client.rssi, client.band, client.ssid, client.section, client.phy,
        client.bandwidth_mhz, client.streams, client.beamforming, client.mu_mimo, client.down_mbps, client.up_mbps,
    )


# ---------------------------------------------------------------- 画面の読み取り


def test_parse_html_page():
    clients = parse_assoc_page(HTML)
    assert [c.mac for c in clients] == [
        "7a:00:00:00:00:01",
        "00:00:5e:00:53:02",
        "00:00:5e:00:53:03",
        "00:00:5e:00:53:05",
        "00:00:5e:00:53:11",
    ]
    first = clients[0]
    assert _key(first) == (
        "7a:00:00:00:00:01", "android-phone", -69, "5GHz", "eoGW-0000000-5", "メッシュフロントホール",
        "11ax/Wi-Fi6", 80, 2, True, True, 216.0, 216.0,
    )
    assert first.comment is None
    assert clients[1].comment == "書斎のノートPC"
    assert clients[1].up_mbps == 648.0
    assert clients[2].hostname is None  # 「(-)」は名前なし
    assert clients[2].streams == 1
    recorder = clients[3]
    assert recorder.hostname == "DMR-XXXX/XX1000"
    assert (recorder.phy, recorder.beamforming, recorder.mu_mimo) == ("11n/Wi-Fi4", False, False)
    camera = clients[4]
    assert (camera.band, camera.rssi, camera.down_mbps, camera.up_mbps) == ("2.4GHz", -57, 6.0, 58.0)


def test_script_contents_are_ignored():
    assert all(c.mac != "00:00:00:00:00:00" for c in parse_assoc_page(HTML))


def test_visible_text_gives_the_same_result():
    assert [_key(c) for c in parse_assoc_page(TEXT)] == [_key(c) for c in parse_assoc_page(HTML)]


def test_login_page_means_session_expired():
    with pytest.raises(RouterAuthError):
        parse_assoc_page(LOGIN_PAGE)


def test_unknown_page_is_reported_as_format_problem():
    with pytest.raises(RouterError) as info:
        parse_assoc_page("<html><body><p>メンテナンス中です</p></body></html>")
    assert not isinstance(info.value, RouterAuthError)


def test_sections_without_clients_is_empty_list():
    page = "<h2>5GHz プライマリー / Example-5G<a>閉じる</a></h2><p>このSSIDに接続している端末はありません。</p>"
    assert parse_assoc_page(page) == []


# ---------------------------------------------------------------- ログインからログアウトまで


class FakeRouter(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _page(self, status: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str, cookie: str | None = None) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", f"{cookie}; path=/cgi-bin/gui/;stok={STOK}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
        server = self.server
        if self.path == "/cgi-bin/gui/adm/index":
            server.logins.append(form)
            if server.mode == "initial":
                return self._page(403, INITIAL_PAGE)
            if form.get("luci_username") == ["adm"] and form.get("luci_password") == [PASSWORD]:
                return self._redirect(f"/cgi-bin/gui/;stok={STOK}/adm/index", COOKIE)
            return self._page(403, LOGIN_PAGE)
        if self.path.endswith("/adm/logout"):
            server.logouts.append((self.path, self.headers.get("Cookie")))
            return self._redirect("/cgi-bin/gui")
        return self._page(404, "not found")

    def do_GET(self):
        server = self.server
        expected = f"/cgi-bin/gui/;stok={STOK}/adm/system/wlanstat_assocsta"
        if server.mode == "ok" and self.path == expected and self.headers.get("Cookie") == COOKIE:
            return self._page(200, HTML)
        return self._page(403, LOGIN_PAGE)


@pytest.fixture
def router_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeRouter)
    server.mode = "ok"
    server.logins = []
    server.logouts = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _client(server, password=PASSWORD):
    return EoHomeGatewayClient(f"127.0.0.1:{server.server_address[1]}", password, timeout=5)


def test_fetch_logs_in_reads_and_logs_out(router_server):
    clients = _client(router_server).fetch_wireless_clients()
    assert len(clients) == 5
    assert router_server.logins[0]["luci_username"] == ["adm"]
    assert router_server.logouts == [(f"/cgi-bin/gui/;stok={STOK}/adm/logout", COOKIE)]


def test_wrong_password(router_server):
    with pytest.raises(RouterAuthError) as info:
        _client(router_server, "wrong").fetch_wireless_clients()
    assert "パスワード" in str(info.value)
    assert "初期設定" not in str(info.value)
    assert router_server.logouts == []


def test_router_not_set_up_yet(router_server):
    router_server.mode = "initial"
    with pytest.raises(RouterAuthError, match="初期設定"):
        _client(router_server).fetch_wireless_clients()


def test_session_rejected_after_login_still_logs_out(router_server):
    router_server.mode = "expire"
    with pytest.raises(RouterAuthError):
        _client(router_server).fetch_wireless_clients()
    assert len(router_server.logouts) == 1


def test_empty_password_does_not_contact_router(router_server):
    with pytest.raises(RouterAuthError):
        _client(router_server, "").fetch_wireless_clients()
    assert router_server.logins == []


def test_unreachable_router():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(RouterError, match="接続できませんでした"):
        EoHomeGatewayClient(f"127.0.0.1:{port}", PASSWORD, timeout=2).fetch_wireless_clients()


def test_create_router():
    router = create_router("eo", None, "pw")
    assert isinstance(router, EoHomeGatewayClient)
    assert router.host is None and router.base_url == "http://192.168.0.1"
    with pytest.raises(RouterError):
        create_router("unknown", None, "pw")
