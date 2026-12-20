"""電波の強さが近い機器を探す（＝ルーターからの距離が同じくらいの機器）。"""

from __future__ import annotations

from .model import Device

DEFAULT_WINDOW_DB = 5


def signal_label(rssi: int | None) -> str:
    if rssi is None:
        return "不明"
    if rssi >= -50:
        return "強い"
    if rssi >= -60:
        return "やや強い"
    if rssi >= -70:
        return "やや弱い"
    return "弱い"


def similar_signal(
    devices: list[Device], target: Device, window_db: int = DEFAULT_WINDOW_DB
) -> list[tuple[Device, int]]:
    """target と同じ帯域で、電波の差が window_db 以内の機器を (機器, 差) で返す。差が小さい順。

    2.4GHz と 5GHz は同じ距離でも値が違うので、帯域が違う機器は比べない。
    """
    reference = target.wireless
    if reference is None or reference.rssi is None:
        return []
    found: list[tuple[Device, int]] = []
    for other in devices:
        if other is target or other.wireless is None or other.wireless.rssi is None:
            continue
        if other.wireless.band != reference.band:
            continue
        diff = other.wireless.rssi - reference.rssi
        if abs(diff) <= window_db:
            found.append((other, diff))
    found.sort(key=lambda item: (abs(item[1]), item[0].display_name))
    return found
