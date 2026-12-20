"""eo光 ホームゲートウェイ（NEC プラットフォームズ製・クイック設定Web）から、
無線でつながっている機器と電波の強さを読む。

実機の画面で確かめた流れ:
  ログイン   POST /cgi-bin/gui/adm/index    luci_username=adm, luci_password=<パスワード>
             → URL に ;stok=<セッション番号> が入った管理画面へ移る
  接続端末   GET  /cgi-bin/gui/;stok=<番号>/adm/system/wlanstat_assocsta
             （情報 > 無線LAN状態 > 接続端末情報）

接続端末の画面には、帯域（5GHz / 2.4GHz / 6GHz）ごとに
「MACアドレス(ホスト名)」「電波強度(RSSI)」「通信方式」「帯域幅」「ストリーム数」
「ビームフォーミング」「MU-MIMO」「下り速度」「上り速度」が並ぶ。
メッシュ中継機につながっている機器はこの画面に出ない。
"""

from __future__ import annotations

import html
import re
import urllib.error
import urllib.parse
import urllib.request

from ..macaddr import normalize
from ..model import WirelessClient
from .base import RouterAuthError, RouterClient, RouterError
from .htmltext import INPUT_CLOSE, INPUT_OPEN, html_to_text

LOGIN_PATH = "/cgi-bin/gui/adm/index"
ASSOC_PATH = "/cgi-bin/gui/;stok={stok}/adm/system/wlanstat_assocsta"
LOGOUT_PATH = "/cgi-bin/gui/;stok={stok}/adm/logout"
MAX_PAGE_BYTES = 2 * 1024 * 1024

_STOK_RE = re.compile(r";stok=([0-9A-Za-z]+)")
_MAC = r"(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}"
_ENTRY_RE = re.compile(rf"({_MAC})\s*\(([^\t\n]*)\)")
_SECTION_RE = re.compile(r"(2\.4|5|6)\s*GHz\s*([^/\t\n]*?)\s*/\s*(\S+)", re.I)
_TOGGLE_SUFFIX = re.compile(r"(?:閉じる|開く)$")
_RSSI_RE = re.compile(r"(-?\d{1,3})\s*dBm", re.I)
_PHY_RE = re.compile(r"\b(11(?:be|ax|ac|n|a|g|b)(?:\s*/\s*Wi-?Fi\s*\d+[A-Za-z]*)?)", re.I)
_BW_RE = re.compile(r"(\d+)\s*MHz", re.I)
_RATE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([MG])bps", re.I)
_SUPPORT_RE = re.compile(r"非対応|対応")
_INPUT_RE = re.compile(f"{INPUT_OPEN}(.*?){INPUT_CLOSE}")
_LOGOUT_FORM_RE = re.compile(r"<form\b[^>]*\bname=[\"']logout[\"'][^>]*>", re.I)
_ACTION_RE = re.compile(r"\baction=[\"']([^\"']+)[\"']", re.I)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """ログイン直後の移動先（stok 入りの URL）を自分で読むため、自動では移動しない。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _match_section(line: str) -> tuple[str, str | None, str | None] | None:
    if "ghz" not in line.lower():
        return None
    match = _SECTION_RE.search(line)
    if not match:
        return None
    ssid = _TOGGLE_SUFFIX.sub("", match.group(3)).strip()
    return f"{match.group(1)}GHz", (match.group(2).strip() or None), (ssid or None)


def _to_mbps(value: str, unit: str) -> float:
    number = float(value)
    return number * 1000 if unit.upper() == "G" else number


def _fill_details(client: WirelessClient, lines: list[str]) -> None:
    values_line = next((line for line in lines if _RSSI_RE.search(line)), None)
    scope = values_line if values_line is not None else "\n".join(lines)

    match = _RSSI_RE.search(scope)
    client.rssi = int(match.group(1)) if match else None
    match = _PHY_RE.search(scope)
    client.phy = re.sub(r"\s+", "", match.group(1)) if match else None
    match = _BW_RE.search(scope)
    client.bandwidth_mhz = int(match.group(1)) if match else None

    rates = [_to_mbps(value, unit) for value, unit in _RATE_RE.findall(scope)]
    client.down_mbps = rates[0] if rates else None
    client.up_mbps = rates[1] if len(rates) > 1 else None

    flags = _SUPPORT_RE.findall(scope)
    client.beamforming = (flags[0] == "対応") if flags else None
    client.mu_mimo = (flags[1] == "対応") if len(flags) > 1 else None

    if values_line is not None:
        cells = [cell.strip() for cell in values_line.split("\t") if cell.strip()]
        for index, cell in enumerate(cells):
            if _BW_RE.fullmatch(cell) and index + 1 < len(cells) and cells[index + 1].isdigit():
                client.streams = int(cells[index + 1])
                break

    match = _INPUT_RE.search("\n".join(lines))
    if match and match.group(1).strip():
        client.comment = match.group(1).strip()


def parse_assoc_page(page: str) -> list[WirelessClient]:
    """「接続端末情報」の画面（HTML でも見えている文字だけでもよい）を読む。"""
    text = html_to_text(page)
    clients: list[WirelessClient] = []
    band = section_label = ssid = None
    found_section = False
    current_lines: list[str] | None = None
    pending: list[tuple[WirelessClient, list[str]]] = []

    for line in text.split("\n"):
        entry = _ENTRY_RE.search(line)
        if entry:
            mac = normalize(entry.group(1))
            if mac:
                hostname = entry.group(2).strip()
                client = WirelessClient(
                    mac=mac,
                    hostname=None if hostname in ("", "-", "－") else hostname,
                    band=band,
                    ssid=ssid,
                    section=section_label,
                )
                current_lines = []
                pending.append((client, current_lines))
            continue
        section = _match_section(line)
        if section:
            found_section = True
            band, section_label, ssid = section
            current_lines = None
            continue
        if current_lines is not None:
            current_lines.append(line)

    for client, lines in pending:
        _fill_details(client, lines)
        clients.append(client)

    if not clients and not found_section:
        if "luci_password" in page or "ログイン画面" in text:
            raise RouterAuthError("ルーターのログインが切れています。もう一度スキャンしてください。")
        raise RouterError("接続端末の画面を読み取れませんでした（画面の形が想定と違います）。")
    return clients


class EoHomeGatewayClient(RouterClient):
    kind = "eo"
    label = "eo光 ホームゲートウェイ（NEC 製・クイック設定Web）"
    default_host = "192.168.0.1"
    username = "adm"

    def __init__(self, host: str | None = None, password: str = "", *, timeout: float = 10.0):
        super().__init__(host, password, timeout=timeout)
        # 家の中の機器なので、PC にプロキシが設定されていても通さない
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    @property
    def base_url(self) -> str:
        return f"http://{self.host or self.default_host}"

    def fetch_wireless_clients(self) -> list[WirelessClient]:
        stok, cookie = self._login()
        page = ""
        try:
            status, _, page = self._request("GET", ASSOC_PATH.format(stok=stok), cookie=cookie)
            if status != 200:
                raise RouterAuthError(
                    f"接続端末の画面を開けませんでした（HTTP {status}）。ログインが切れた可能性があります。"
                )
            return parse_assoc_page(page)
        finally:
            self._logout(stok, cookie, page)

    # ------------------------------------------------------------ 内部

    def _request(self, method: str, path: str, *, form: dict | None = None, cookie: str | None = None):
        url = self.base_url + path
        data = urllib.parse.urlencode(form).encode("ascii") if form is not None else None
        headers = {
            "User-Agent": "Mozilla/5.0 (HomeWifiRadar)",
            "Referer": self.base_url + "/cgi-bin/gui",
            "Accept": "text/html,*/*",
        }
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return response.status, response.headers, _read_text(response)
        except urllib.error.HTTPError as err:
            try:
                body = _read_text(err)
            except OSError:
                body = ""
            return err.code, err.headers, body
        except (urllib.error.URLError, OSError) as err:
            reason = getattr(err, "reason", err)
            raise RouterError(f"ルーター（{self.host or self.default_host}）に接続できませんでした: {reason}") from err

    def _login(self) -> tuple[str, str | None]:
        if not self.password:
            raise RouterAuthError("ルーターのパスワードが入力されていません。")
        _, headers, body = self._request(
            "POST", LOGIN_PATH, form={"luci_username": self.username, "luci_password": self.password}
        )
        location = headers.get("Location", "") if headers else ""
        match = _STOK_RE.search(location) or _STOK_RE.search(body)
        cookie = _cookie_header(headers.get_all("Set-Cookie") if headers else None)
        if not match:
            if "初期パスワード入力" in body:
                raise RouterAuthError(
                    "ルーターの初期設定（クイック設定Webパスワードの設定）が終わっていません。"
                    f"一度ブラウザで {self.base_url}/ を開いて設定してください。"
                )
            raise RouterAuthError("ルーターにログインできませんでした。パスワードを確かめてください。")
        return match.group(1), cookie

    def _logout(self, stok: str, cookie: str | None, page: str) -> None:
        """使い終わったらログアウトする（ルーターの管理画面を人が開くときの邪魔にならないように）。"""
        path = None
        form = _LOGOUT_FORM_RE.search(page or "")
        if form:
            action = _ACTION_RE.search(form.group(0))
            if action:
                path = html.unescape(action.group(1))
        if not path or not path.startswith("/"):
            path = LOGOUT_PATH.format(stok=stok)
        try:
            self._request("POST", path, form={}, cookie=cookie)
        except RouterError:
            pass


def _read_text(response) -> str:
    raw = response.read(MAX_PAGE_BYTES)
    charset = None
    try:
        charset = response.headers.get_content_charset()
    except AttributeError:
        pass
    return raw.decode(charset or "utf-8", errors="replace")


def _cookie_header(set_cookies: list[str] | None) -> str | None:
    pairs = []
    for item in set_cookies or []:
        pair = item.split(";", 1)[0].strip()
        if "=" in pair:
            pairs.append(pair)
    return "; ".join(pairs) or None
