"""ルーターから無線の接続一覧（電波の強さ）を読むための共通部分。"""

from __future__ import annotations

from ..model import WirelessClient


class RouterError(Exception):
    """ルーターとのやりとりに失敗した。"""


class RouterAuthError(RouterError):
    """ルーターにログインできなかった（パスワード違い・ログイン切れなど）。"""


class RouterClient:
    """ルーター 1 種類分の読み取り方。新しいルーターに対応するときはこれを継承する。"""

    kind = ""
    label = ""
    default_host = "192.168.0.1"

    def __init__(self, host: str | None = None, password: str = "", *, timeout: float = 10.0):
        # host が None のときは、スキャンのときにゲートウェイのアドレスを入れる
        self.host = host
        self.password = password
        self.timeout = timeout

    def fetch_wireless_clients(self) -> list[WirelessClient]:
        raise NotImplementedError
