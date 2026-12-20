"""MAC アドレスの扱いと、メーカー（OUI）の引き当て。"""

from __future__ import annotations

import csv
import io
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
MAX_OUI_BYTES = 64 * 1024 * 1024

_HEX = re.compile(r"^[0-9a-fA-F]+$")


def normalize(mac: str | None) -> str | None:
    """MAC アドレスを "aa:bb:cc:dd:ee:ff" の形にそろえる。読めなければ None。"""
    if not mac:
        return None
    text = mac.strip()
    parts = re.split(r"[:\-]", text)
    if len(parts) == 6:
        if not all(1 <= len(p) <= 2 and _HEX.match(p) for p in parts):
            return None
        return ":".join(p.zfill(2).lower() for p in parts)
    compact = text.replace(".", "")
    if len(compact) == 12 and _HEX.match(compact):
        return ":".join(compact[i : i + 2].lower() for i in range(0, 12, 2))
    return None


def _first_octet(mac: str) -> int:
    return int(mac[:2], 16)


def is_multicast(mac: str) -> bool:
    return bool(_first_octet(mac) & 0x01)


def is_randomized(mac: str | None) -> bool:
    """ローカル管理ビットが立っている（スマホなどがランダムに作った）アドレスか。"""
    if not mac:
        return False
    octet = _first_octet(mac)
    return bool(octet & 0x02) and not octet & 0x01


def is_usable(mac: str | None) -> bool:
    """機器のアドレスとして扱えるか（空・全ゼロ・ブロードキャスト・マルチキャストを除く）。"""
    if not mac or mac == "00:00:00:00:00:00":
        return False
    return not is_multicast(mac)


def data_dir() -> Path:
    """メーカー一覧などを置く場所。HWR_DATA_DIR で変えられる。"""
    override = os.environ.get("HWR_DATA_DIR")
    if override:
        return Path(override)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "HomeWifiRadar"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "homewifiradar"


def default_oui_path() -> Path:
    return data_dir() / "oui.csv"


class OuiDatabase:
    """MAC アドレスの先頭（OUI）からメーカー名を引く。"""

    def __init__(self, entries: dict[str, str] | None = None):
        self._entries = dict(entries or {})
        self._lengths = sorted({len(k) for k in self._entries}, reverse=True)

    def __len__(self) -> int:
        return len(self._entries)

    @classmethod
    def from_csv_text(cls, text: str) -> "OuiDatabase":
        """IEEE の CSV（Registry, Assignment, Organization Name, ...）を読む。"""
        entries: dict[str, str] = {}
        for row in csv.reader(io.StringIO(text)):
            if len(row) < 3:
                continue
            assignment = row[1].strip().upper()
            if len(assignment) not in (6, 7, 9) or not _HEX.match(assignment):
                continue
            name = " ".join(row[2].split())
            if name:
                entries[assignment] = name
        return cls(entries)

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "OuiDatabase":
        target = Path(path) if path else default_oui_path()
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return cls()
        return cls.from_csv_text(text)

    def lookup(self, mac: str | None) -> str | None:
        """メーカー名を返す。ランダム化されたアドレスにはメーカーが無いので None。"""
        if not mac or is_randomized(mac):
            return None
        digits = mac.replace(":", "").upper()
        for length in self._lengths:
            hit = self._entries.get(digits[:length])
            if hit:
                return hit
        return None


def save_oui_data(data: bytes, dest: str | os.PathLike | None = None, *, min_entries: int = 1000) -> int:
    """メーカー一覧の CSV を確かめてから保存し、件数を返す。"""
    if len(data) > MAX_OUI_BYTES:
        raise ValueError("メーカー一覧のデータが大きすぎます")
    database = OuiDatabase.from_csv_text(data.decode("utf-8", errors="replace"))
    if len(database) < min_entries:
        raise ValueError(f"メーカー一覧（IEEE の OUI の CSV）の形ではありません（読めたのは {len(database)} 件）")
    target = Path(dest) if dest else default_oui_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, target)
    return len(database)


def update_oui(
    url: str = IEEE_OUI_URL,
    dest: str | os.PathLike | None = None,
    *,
    timeout: float = 60.0,
    min_entries: int = 1000,
) -> int:
    """IEEE のメーカー一覧をダウンロードして保存し、件数を返す。"""
    request = urllib.request.Request(
        url, headers={"User-Agent": f"Mozilla/5.0 (compatible; HomeWifiRadar/{__version__})"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_OUI_BYTES + 1)
    except (urllib.error.URLError, OSError) as err:
        reason = getattr(err, "code", None) or getattr(err, "reason", err)
        raise ValueError(
            f"メーカー一覧をダウンロードできませんでした（{reason}）。"
            f"ブラウザで {url} を保存し、`python run.py update-oui --file 保存したファイル` で取り込めます"
        ) from err
    return save_oui_data(data, dest, min_entries=min_entries)


def import_oui_file(path: str | os.PathLike, dest: str | os.PathLike | None = None, *, min_entries: int = 1000) -> int:
    """手元に保存したメーカー一覧の CSV を取り込む。"""
    source = Path(path)
    if source.stat().st_size > MAX_OUI_BYTES:
        raise ValueError("メーカー一覧のデータが大きすぎます")
    return save_oui_data(source.read_bytes(), dest, min_entries=min_entries)
