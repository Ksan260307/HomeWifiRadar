"""集めた手がかりから、機器の種類を推定する。

手がかりごとに「どの種類らしいか」と「どれくらい強い根拠か（重み）」を出し、
いちばん強い根拠を持つ種類を選ぶ。根拠はすべて文章で残し、画面に「判断の根拠」として出す。
"""

from __future__ import annotations

import re
from collections import defaultdict

from .model import NAME_SOURCE_LABELS, Device
from .probes import PROBE_PORTS

KINDS: dict[str, tuple[str, str]] = {
    "router": ("ルーター", "📶"),
    "self": ("このPC", "💻"),
    "phone": ("スマホ", "📱"),
    "tablet": ("タブレット", "📱"),
    "apple_mobile": ("iPhone / iPad", "📱"),
    "mobile": ("スマホ・タブレット（推定）", "📱"),
    "pc": ("パソコン", "💻"),
    "game": ("ゲーム機", "🎮"),
    "tv": ("テレビ・動画機器", "📺"),
    "recorder": ("レコーダー", "📼"),
    "speaker": ("スマートスピーカー", "🔊"),
    "camera": ("カメラ", "📷"),
    "printer": ("プリンター", "🖨️"),
    "iot": ("家電・IoT 機器", "🔌"),
    "unknown": ("不明", "❔"),
}

CONFIDENCE_LABELS = {"high": "高い", "medium": "ふつう", "low": "低い"}

# 機器の名前（正規表現, 種類, 説明[, 重み]）。上から順に見て、最初に当たったものを使う。重みの既定は 80。
NAME_RULES: list[tuple] = [
    (r"iphone", "phone", "iPhone"),
    (r"ipad", "tablet", "iPad"),
    (r"macbook|imac|mac-?mini|mac-?studio|mac-?pro", "pc", "Mac"),
    (r"galaxy-?tab|^sm-[tx]\d|lavie-?tab|fire-?hd|mediapad|matepad|lenovo-?tab", "tablet", "タブレットの機種名"),
    (
        r"aquos-?tv|bravia|viera|regza|chromecast|google-?tv|android-?tv|fire-?tv|apple-?tv|roku"
        r"|(?:^|[-_ ])tv(?:$|[-_ ])",
        "tv",
        "テレビ・動画機器の名前",
    ),
    (
        r"android|pixel|galaxy|^sm-[a-z]\d|moto|xperia|aquos|^so-\d|^sh-\d|^sc-\d|oppo|^cph\d|xiaomi|redmi"
        r"|huawei|zenfone|arrows|rakuten-?(?:mini|hand|big)|nothing-?phone",
        "phone",
        "スマホの機種名",
    ),
    (r"^ps[345](?:$|[-_ ])|playstation", "game", "PlayStation"),
    (r"nintendo|switch", "game", "Nintendo Switch など"),
    (r"xbox", "game", "Xbox"),
    (r"^dmr-|diga|^bdr-|recorder|nasne", "recorder", "レコーダーの型番"),
    # 55ZX900 / TH-55ZX900 / KJ-55X9000H / 4T-C50AN1 のように、画面サイズの数字で始まるテレビの型番
    (r"^(?:th-|kj-|4t-c)?\d{2}[a-z]{1,3}\d{2,4}", "tv", "画面サイズの数字で始まる、テレビの型番によくある形", 60),
    (r"echo|alexa|google-?home|nest-?(?:mini|audio|hub)|homepod|sonos", "speaker", "スマートスピーカー"),
    (r"camera|ipcam|tapo|atom-?cam|(?:^|[-_])cam(?:$|[-_\d])", "camera", "カメラ"),
    (
        r"epson|canon|brother|^ep-\d|^px-|^mfc|^dcp|^hl-|pixus|^ew-m|deskjet|officejet|laserjet|printer",
        "printer",
        "プリンター",
    ),
    (
        r"desktop-|laptop-|^win-|-pc(?:$|[-_\d])|^pc-|thinkpad|surface|dynabook|vaio|lavie|let'?s-?note|notebook",
        "pc",
        "パソコンによくある名前",
    ),
]

# mDNS の機種情報（_device-info の model=）
MODEL_RULES: list[tuple[str, str, int, str]] = [
    (r"^ipad", "tablet", 85, "iPad"),
    (r"^iphone", "phone", 85, "iPhone"),
    (r"^(?:macbook|imac|macmini|macpro|mac\d)", "pc", 85, "Mac"),
    (r"^appletv", "tv", 85, "Apple TV"),
    (r"^audioaccessory", "speaker", 85, "HomePod"),
    (r"^d\d+[a-z]*ap$", "phone", 70, "iPhone の内部型番"),
    (r"^j\d+[a-z]*ap$", "apple_mobile", 40, "iPad や Apple TV の内部型番"),
]

# mDNS で公開しているサービス
SERVICE_RULES: dict[str, tuple[str | None, int, str]] = {
    "_companion-link._tcp": (None, 0, "Apple 製品どうしの連携"),
    "_apple-mobdev2._tcp": ("apple_mobile", 50, "iPhone / iPad の同期"),
    "_airplay._tcp": ("tv", 40, "AirPlay の受信（Apple TV・テレビ・Mac など）"),
    "_raop._tcp": ("speaker", 30, "AirPlay スピーカー"),
    "_googlecast._tcp": ("tv", 60, "Google Cast（Chromecast・テレビ・スピーカー）"),
    "_ipp._tcp": ("printer", 60, "印刷"),
    "_ipps._tcp": ("printer", 60, "印刷"),
    "_printer._tcp": ("printer", 60, "印刷"),
    "_pdl-datastream._tcp": ("printer", 60, "印刷"),
    "_scanner._tcp": ("printer", 50, "スキャナー"),
    "_uscan._tcp": ("printer", 50, "スキャナー"),
    "_hap._tcp": ("iot", 50, "HomeKit 対応の家電"),
    "_spotify-connect._tcp": ("speaker", 40, "Spotify Connect"),
    "_amzn-wplay._tcp": ("tv", 50, "Fire TV"),
    "_smb._tcp": ("pc", 40, "ファイル共有"),
    "_rfb._tcp": ("pc", 40, "画面共有"),
    "_adb-tls-connect._tcp": ("phone", 50, "Android のワイヤレスデバッグ"),
    "_adb-tls-pairing._tcp": ("phone", 50, "Android のワイヤレスデバッグ"),
    "_fc9f5ed42c8a._tcp": ("phone", 35, "Quick Share（Android などのファイル共有）"),
    "_mi-connect._udp": ("phone", 40, "Xiaomi の端末どうしの連携（スマホ・タブレットなど）"),
}

# 開いているポート
PORT_RULES: dict[int, tuple[str | None, int]] = {
    62078: ("apple_mobile", 70),
    8008: ("tv", 45),
    8009: ("tv", 45),
    5555: ("phone", 40),
    9100: ("printer", 60),
    631: ("printer", 50),
    554: ("camera", 45),
    3389: ("pc", 60),
    548: ("pc", 50),
    445: ("pc", 35),
}

# メーカー名（正規表現, 種類, 重み, 説明）
VENDOR_RULES: list[tuple[str, str | None, int, str]] = [
    (r"nintendo", "game", 60, "ゲーム機のメーカー"),
    (r"sony interactive", "game", 60, "PlayStation のメーカー"),
    (r"motorola", "phone", 50, "スマホのメーカー"),
    (r"seiko epson|canon|brother", "printer", 45, "プリンターのメーカー"),
    (r"espressif|tuya", "iot", 40, "Wi-Fi 家電やスマートプラグによく使われる部品のメーカー"),
    (r"apple", None, 0, "iPhone・iPad・Mac など"),
    (r"amazon", None, 0, "Echo・Fire TV など"),
    (r"google", None, 0, "Nest・Chromecast など"),
    (r"hon hai|foxconn|cloud network technology", None, 0, "Foxconn 系。PC やゲーム機の無線部品によく使われる"),
    (r"panasonic", None, 0, "テレビ・レコーダー・家電など"),
    (r"tp-link", None, 0, "ルーター・カメラ・スマート家電など"),
    (r"nec platforms|buffalo|i-o data|elecom|netgear|asustek", None, 0, "ルーターなどネットワーク機器のメーカー"),
]

_TAPO_LIKE = re.compile(r"(?:^|\s)c\d{3}(?:$|\s)", re.I)


def _confidence(weight: int) -> str:
    if weight >= 80:
        return "high"
    if weight >= 45:
        return "medium"
    return "low"


def collect_votes(device: Device) -> list[tuple[str | None, int, str]]:
    """(種類 or None, 重み, 根拠の文) の一覧。種類が None のものは根拠として残すだけ。"""
    votes: list[tuple[str | None, int, str]] = []
    if device.is_self:
        votes.append(("self", 100, "このアプリを動かしている PC"))
    if device.is_gateway:
        votes.append(("router", 100, "デフォルトゲートウェイ（この家のルーター）"))

    for source, name in device.names.items():
        if not name:
            continue
        label = NAME_SOURCE_LABELS.get(source, source)
        for rule in NAME_RULES:
            pattern, kind, hint = rule[:3]
            weight = rule[3] if len(rule) > 3 else 80
            if re.search(pattern, name, re.I):
                votes.append((kind, weight, f"{label}の名前が「{name}」（{hint}）"))
                break

    vendor = device.vendor or ""
    if re.search(r"tp-link", vendor, re.I) and _TAPO_LIKE.search(" ".join(device.names.values())):
        votes.append(("camera", 70, "TP-Link 製で、名前が「C＋数字 3 桁」（Tapo の見守りカメラの型番によくある形）"))

    if device.model:
        for pattern, kind, weight, hint in MODEL_RULES:
            if re.search(pattern, device.model, re.I):
                votes.append((kind, weight, f"mDNS の機種情報が「{device.model}」（{hint}）"))
                break
        else:
            votes.append((None, 0, f"mDNS の機種情報が「{device.model}」"))

    for service in device.mdns_services:
        kind, weight, hint = SERVICE_RULES.get(service.lower(), (None, 0, ""))
        text = f"mDNS で「{service}」を公開している"
        votes.append((kind, weight, f"{text}（{hint}）" if hint else text))

    for port in device.open_ports:
        kind, weight = PORT_RULES.get(port, (None, 0))
        meaning = PROBE_PORTS.get(port)
        votes.append((kind, weight, f"ポート {port} が開いている" + (f"（{meaning}）" if meaning else "")))

    if vendor:
        for pattern, kind, weight, hint in VENDOR_RULES:
            if re.search(pattern, vendor, re.I):
                votes.append((kind, weight, f"メーカーが {vendor}（{hint}）"))
                break
        else:
            votes.append((None, 0, f"メーカーが {vendor}"))

    if device.ttl == 128:
        # Windows に多い値だが、テレビなどの家電でも見かけるので種類は決めない
        votes.append((None, 0, "ping の TTL が 128（Windows によくある値。テレビなどの家電でも見かける）"))
    elif device.ttl == 64:
        votes.append((None, 0, "ping の TTL が 64（Android・iPhone・Mac・Linux によくある値）"))
    elif device.ttl == 255:
        votes.append(("iot", 20, "ping の TTL が 255（ルーターや組み込み家電によくある値）"))

    if device.randomized_mac:
        if device.ttl == 128:
            votes.append((None, 0, "MAC アドレスがランダム化されている"))
        else:
            votes.append(("mobile", 30, "MAC アドレスがランダム化されている（最近のスマホ・タブレットがよく使う方式）"))
    return votes


def classify(device: Device) -> None:
    """device の種類・アイコン・確からしさ・根拠を埋める。"""
    votes = collect_votes(device)
    best: dict[str, int] = defaultdict(int)
    total: dict[str, int] = defaultdict(int)
    for kind, weight, _ in votes:
        if kind:
            best[kind] = max(best[kind], weight)
            total[kind] += weight
    if best:
        # いちばん強い根拠で決め、同じ強さなら根拠の合計で決める
        kind = max(best, key=lambda k: (best[k], total[k]))
        confidence = _confidence(best[kind])
    else:
        kind, confidence = "unknown", "low"
    device.kind = kind
    device.kind_label, device.icon = KINDS[kind]
    device.confidence = confidence
    device.evidence = [text for _, _, text in sorted(votes, key=lambda v: -v[1])]
    if device.randomized_mac and "ランダム化されているため" not in " ".join(device.notes):
        device.notes.append("MAC アドレスがランダム化されているため、メーカーは分かりません")
