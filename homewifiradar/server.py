"""ブラウザで見る画面と、その裏の小さな Web サーバー。

- この PC の中（127.0.0.1）からしか開けない。家の他の端末や外からは見えない。
- 別のサイトからこのサーバーを操作されないよう、Host / Origin / Content-Type を確かめる。
- ルーターのパスワードはメモリ上にだけ置き、ファイルにも画面への応答にも出さない。
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from . import __version__
from .macaddr import OuiDatabase, update_oui
from .routers import RouterError, create_router, list_router_types
from .scanner import ScanOptions, scan

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
MAX_BODY_BYTES = 16 * 1024
CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


def valid_router_host(host: str) -> bool:
    """ルーターのアドレスとして受け付けるのは、家の中のアドレス（プライベート IPv4）だけ。"""
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return address.is_private and not address.is_loopback and not address.is_unspecified


class AppState:
    def __init__(
        self,
        scan_fn: Callable = scan,
        oui: OuiDatabase | None = None,
        *,
        oui_updater: Callable[[], int] = update_oui,
        oui_loader: Callable[[], OuiDatabase] = OuiDatabase.load,
    ):
        self.lock = threading.Lock()
        self.scan_fn = scan_fn
        self.oui_updater = oui_updater
        self.oui_loader = oui_loader
        self.oui = oui if oui is not None else oui_loader()
        self.oui_updating = False
        self.oui_message: str | None = None
        self.scanning = False
        self.phase = "idle"
        self.message = ""
        self.error: str | None = None
        self.result: dict | None = None
        self.seen: dict[str, dict] = {}
        self.previous_keys: set[str] | None = None
        self._router_password: str | None = None
        self._router_saved_for: tuple[str, str] | None = None

    # -------------------------------------------------------------- 状態

    def snapshot(self) -> dict:
        with self.lock:
            saved = self._router_saved_for
            return {
                "version": __version__,
                "scanning": self.scanning,
                "phase": self.phase,
                "message": self.message,
                "error": self.error,
                "has_result": self.result is not None,
                "router_password_saved": self._router_password is not None,
                "router_saved_for": {"type": saved[0], "host": saved[1]} if saved else None,
                "oui_count": len(self.oui),
                "oui_updating": self.oui_updating,
                "oui_message": self.oui_message,
            }

    def start_oui_update(self) -> tuple[bool, str]:
        with self.lock:
            if self.oui_updating:
                return False, "メーカー一覧を取得しています"
            self.oui_updating = True
            self.oui_message = "メーカー一覧をダウンロードしています"
        threading.Thread(target=self._update_oui, daemon=True).start()
        return True, ""

    def _update_oui(self) -> None:
        try:
            count = self.oui_updater()
            database = self.oui_loader()
            with self.lock:
                self.oui = database
                self.oui_message = f"メーカー一覧を取り込みました（{count} 件）"
        except Exception as err:  # 画面にはわかる言葉で出す
            with self.lock:
                self.oui_message = str(err) or "メーカー一覧を取得できませんでした"
        finally:
            with self.lock:
                self.oui_updating = False

    def result_payload(self) -> dict | None:
        with self.lock:
            return self.result

    def forget_password(self) -> None:
        with self.lock:
            self._router_password = None
            self._router_saved_for = None

    # -------------------------------------------------------------- スキャン

    def start_scan(self, request: dict) -> tuple[bool, str]:
        router_request = request.get("router") or {}
        if not isinstance(router_request, dict):
            return False, "ルーターの設定の形が正しくありません"
        router_type = str(router_request.get("type") or "")
        host = str(router_request.get("host") or "").strip()
        password = router_request.get("password")
        password = password if isinstance(password, str) and password else None
        remember = bool(router_request.get("remember"))
        extra_warnings: list[str] = []

        with self.lock:
            if self.scanning:
                return False, "スキャン中です"
            router = None
            if router_type:
                if host and not valid_router_host(host):
                    return False, "ルーターのアドレスは、家の中のアドレス（例: 192.168.0.1）を入れてください"
                if password is None and self._router_saved_for == (router_type, host):
                    password = self._router_password
                if password is None:
                    extra_warnings.append("ルーターのパスワードが入っていないため、電波の強さは読みませんでした")
                else:
                    if remember:
                        self._router_password = password
                        self._router_saved_for = (router_type, host)
                    elif self._router_saved_for == (router_type, host):
                        self._router_password = None
                        self._router_saved_for = None
                    try:
                        router = create_router(router_type, host or None, password)
                    except RouterError as err:
                        return False, str(err)
            self.scanning = True
            self.phase = "prepare"
            self.message = "スキャンを始めます"
            self.error = None
        threading.Thread(target=self._run, args=(router, extra_warnings), daemon=True).start()
        return True, ""

    def _progress(self, phase: str, message: str) -> None:
        with self.lock:
            self.phase = phase
            self.message = message

    def _run(self, router, extra_warnings: list[str]) -> None:
        try:
            with self.lock:
                oui = self.oui
            result = self.scan_fn(ScanOptions(router=router), progress=self._progress, oui=oui)
            data = result.to_dict()
            data["warnings"] = extra_warnings + data["warnings"]
            with self.lock:
                self._apply_history(data)
                self.result = data
                self.phase = "done"
                self.message = f"{len(data['devices'])} 台見つかりました"
        except Exception as err:  # 画面にはわかる言葉で出す
            with self.lock:
                self.error = f"スキャンに失敗しました: {err}"
                self.phase = "error"
        finally:
            with self.lock:
                self.scanning = False

    def _apply_history(self, data: dict) -> None:
        """前回のスキャンと比べて、新しく現れた機器・見えなくなった機器に印を付ける。"""
        now = time.time()
        keys = set()
        for device in data["devices"]:
            key = device["key"]
            keys.add(key)
            device["new"] = self.previous_keys is not None and key not in self.previous_keys
            entry = self.seen.setdefault(key, {"first_seen": now})
            entry.update(
                last_seen=now,
                name=device["display_name"],
                ip=device["ip"],
                mac=device["mac"],
                icon=device["icon"],
                kind_label=device["kind_label"],
            )
            device["first_seen"] = entry["first_seen"]
        gone = []
        if self.previous_keys is not None:
            for key in self.previous_keys - keys:
                entry = self.seen.get(key)
                if entry:
                    gone.append({"key": key, **entry})
        data["gone"] = sorted(gone, key=lambda item: -item["last_seen"])
        self.previous_keys = keys


class Handler(BaseHTTPRequestHandler):
    server_version = "HomeWifiRadar"
    sys_version = ""

    def log_message(self, format, *args):  # noqa: A002 - 標準ライブラリの名前に合わせる
        pass

    # -------------------------------------------------------------- 共通

    @property
    def state(self) -> AppState:
        return self.server.state  # type: ignore[attr-defined]

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").strip().lower() in self._allowed_hosts()

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _forbidden(self) -> None:
        self._json(403, {"error": "この画面は http://127.0.0.1 で開いてください"})

    # -------------------------------------------------------------- GET

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._forbidden()
        path = urlsplit(self.path).path
        if path in STATIC_FILES:
            name, content_type = STATIC_FILES[path]
            try:
                body = (WEB_DIR / name).read_bytes()
            except OSError:
                return self._json(404, {"error": "見つかりません"})
            return self._send(200, body, content_type)
        if path == "/api/state":
            return self._json(200, self.state.snapshot())
        if path == "/api/result":
            return self._json(200, self.state.result_payload())
        if path == "/api/routers":
            return self._json(200, {"routers": list_router_types()})
        return self._json(404, {"error": "見つかりません"})

    do_HEAD = do_GET

    # -------------------------------------------------------------- POST

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._forbidden()
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() not in {f"http://{h}" for h in self._allowed_hosts()}:
            return self._forbidden()
        if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
            return self._json(415, {"error": "JSON で送ってください"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._json(400, {"error": "長さが読めません"})
        if length < 0 or length > MAX_BODY_BYTES:
            return self._json(413, {"error": "大きすぎます"})
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._json(400, {"error": "JSON が読めません"})
        if not isinstance(data, dict):
            return self._json(400, {"error": "JSON の形が正しくありません"})

        path = urlsplit(self.path).path
        if path == "/api/scan":
            started, message = self.state.start_scan(data)
            return self._json(202 if started else 409, {"started": started, "message": message})
        if path == "/api/forget-password":
            self.state.forget_password()
            return self._json(200, {"ok": True})
        if path == "/api/update-oui":
            started, message = self.state.start_oui_update()
            return self._json(202 if started else 409, {"started": started, "message": message})
        return self._json(404, {"error": "見つかりません"})


class RadarServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, state: AppState):
        super().__init__(address, Handler)
        self.state = state


def make_server(port: int = 8765, *, state: AppState | None = None, tries: int = 10) -> RadarServer:
    """127.0.0.1 で待ち受けるサーバーを作る。ポートが使用中なら次の番号を試す。"""
    state = state or AppState()
    last_error: OSError | None = None
    for candidate in ([port] if port == 0 else range(port, port + tries)):
        try:
            return RadarServer(("127.0.0.1", candidate), state)
        except OSError as err:
            last_error = err
    raise OSError(f"ポート {port}〜{port + tries - 1} がすべて使用中です") from last_error


def serve(port: int = 8765, *, open_browser: bool = True) -> None:
    httpd = make_server(port)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"HomeWifiRadar を起動しました: {url}")
    print("終わるときは、この窓で Ctrl+C を押してください。")
    if open_browser:
        threading.Timer(0.6, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
