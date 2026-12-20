"""コマンドラインの入口。引数なしで起動すると、ブラウザの画面が開く。"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import unicodedata
from pathlib import Path

from . import __version__
from .macaddr import IEEE_OUI_URL, OuiDatabase, default_oui_path, import_oui_file, update_oui
from .nearby import similar_signal
from .routers import ROUTER_TYPES, RouterError, create_router
from .routers.eo_hgw import parse_assoc_page

PASSWORD_ENV = "HWR_ROUTER_PASSWORD"


def _setup_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _fit(text: str, width: int) -> str:
    if display_width(text) <= width:
        return text + " " * (width - display_width(text))
    out = ""
    for ch in text:
        if display_width(out + ch) > width - 1:
            break
        out += ch
    out += "…"
    return out + " " * (width - display_width(out))


def format_table(headers: list[str], rows: list[list[str]], max_width: int = 30) -> str:
    widths = [min(max_width, max([display_width(h)] + [display_width(r[i]) for r in rows])) for i, h in enumerate(headers)]
    lines = ["  ".join(_fit(h, w) for h, w in zip(headers, widths)).rstrip()]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(_fit(cell, w) for cell, w in zip(row, widths)).rstrip())
    return "\n".join(lines)


def _signal_text(device) -> str:
    wireless = device.wireless
    if not wireless or wireless.rssi is None:
        return "-"
    return f"{wireless.rssi}dBm {wireless.band or ''}".strip()


def _device_rows(devices) -> list[list[str]]:
    rows = []
    for d in devices:
        mac = (d.mac or "-") + (" *" if d.randomized_mac else "")
        rows.append([d.kind_label, d.display_name, _signal_text(d), d.ip or "-", mac, d.vendor or "", d.state])
    return rows


def _router_password() -> str:
    password = os.environ.get(PASSWORD_ENV)
    if password:
        return password
    if not sys.stdin.isatty():
        raise SystemExit(f"ルーターのパスワードを入力できません。環境変数 {PASSWORD_ENV} で渡してください。")
    return getpass.getpass("ルーターのパスワード（画面には表示されません）: ")


def cmd_scan(args) -> int:
    from .scanner import ScanOptions, scan

    router = None
    if args.router:
        router = create_router(args.router, args.router_host, _router_password())
    options = ScanOptions(subnet=args.subnet, names=not args.no_names, ports=not args.no_ports, router=router)

    def progress(phase: str, message: str) -> None:
        if not args.json and phase != "done":
            print(f"… {message}", file=sys.stderr)

    oui = OuiDatabase.load()
    result = scan(options, progress=progress, oui=oui)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0

    net = result.network
    wifi = result.wifi
    print()
    print(f"ネットワーク {net.network}  この PC {net.ip}  ゲートウェイ {net.gateway or '-'}")
    if wifi and wifi.ssid:
        extra = " / ".join(x for x in [f"{wifi.rssi}dBm" if wifi.rssi is not None else "", wifi.band or ""] if x)
        print(f"Wi-Fi {wifi.ssid}" + (f"（この PC の電波 {extra}）" if extra else ""))
    print()
    headers = ["種類", "名前", "電波", "IP", "MAC", "メーカー", "状態"]
    print(format_table(headers, _device_rows(result.devices)))
    print()
    print(f"{len(result.devices)} 台（{result.finished_at - result.started_at:.1f} 秒）  * はランダム化された MAC アドレス")
    if result.router:
        print(("ルーター: " if result.router["ok"] else "ルーター（失敗）: ") + result.router["message"])
    for warning in result.warnings:
        print(f"注意: {warning}")
    if len(oui) == 0:
        print("注意: メーカー一覧がまだ無いため、メーカー名は出ていません（python run.py update-oui で取り込めます）")

    if args.near:
        targets = result.find(args.near)
        if not targets:
            print(f"\n「{args.near}」を含む機器は見つかりませんでした")
        for target in targets:
            print(f"\n■ {target.display_name}（{_signal_text(target)}）と同じくらいの電波の機器（±5dB・同じ帯域）")
            similar = similar_signal(result.devices, target)
            if target.wireless is None:
                print("  電波の強さが分からないため比べられません（--router でルーターから読むと分かります）")
            elif not similar:
                print("  ありません")
            for other, diff in similar:
                print(f"  {other.display_name}  {other.wireless.rssi}dBm（{diff:+d}）")
    return 0


def cmd_update_oui(args) -> int:
    if args.file:
        count = import_oui_file(args.file)
    else:
        print(f"メーカー一覧をダウンロードしています: {args.url}")
        count = update_oui(args.url)
    print(f"{count} 件を保存しました: {default_oui_path()}")
    return 0


def cmd_parse_router_page(args) -> int:
    page = Path(args.file).read_text(encoding="utf-8", errors="replace")
    clients = parse_assoc_page(page)
    rows = [
        [c.mac, c.hostname or "-", f"{c.rssi}dBm" if c.rssi is not None else "-", c.band or "-", c.ssid or "-", c.phy or "-"]
        for c in clients
    ]
    print(format_table(["MAC", "ホスト名", "電波", "帯域", "SSID", "通信方式"], rows))
    print(f"\n{len(clients)} 台")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="homewifiradar",
        description="家の Wi-Fi につながっている機器と、電波の強さを一覧にします。",
    )
    parser.add_argument("--version", action="version", version=f"HomeWifiRadar {__version__}")
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="ブラウザの画面で使う（引数なしのときはこれ）")
    serve.add_argument("--port", type=int, default=8765, help="待ち受けるポート（既定: 8765）")
    serve.add_argument("--no-open", action="store_true", help="ブラウザを自動で開かない")

    scan = sub.add_parser("scan", help="一度だけ調べて、結果を表で出す")
    scan.add_argument("--subnet", help="調べる範囲（例: 192.168.0.0/24）。既定はこの PC のネットワーク")
    scan.add_argument("--router", choices=sorted(ROUTER_TYPES), help="電波の強さを読むルーターの種類")
    scan.add_argument("--router-host", help="ルーターのアドレス（既定: ゲートウェイ）")
    scan.add_argument("--near", metavar="名前", help="この名前を含む機器と、同じくらいの電波の機器を出す")
    scan.add_argument("--json", action="store_true", help="JSON で出す")
    scan.add_argument("--no-names", action="store_true", help="mDNS・NetBIOS・DNS で名前を尋ねない")
    scan.add_argument("--no-ports", action="store_true", help="TCP ポートを確かめない")

    oui = sub.add_parser("update-oui", help="メーカー一覧（IEEE の OUI）をダウンロードする")
    oui.add_argument("--url", default=IEEE_OUI_URL)
    oui.add_argument("--file", help="ダウンロードせず、手元に保存した oui.csv を取り込む")

    parse = sub.add_parser("parse-router-page", help="保存したルーターの「接続端末情報」画面を読み取る（調査用）")
    parse.add_argument("file")
    return parser


def main(argv: list[str] | None = None) -> int:
    _setup_output()
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        arguments = ["serve"]
    args = build_parser().parse_args(arguments)
    try:
        if args.command == "serve":
            from .server import serve

            serve(args.port, open_browser=not args.no_open)
            return 0
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "update-oui":
            return cmd_update_oui(args)
        if args.command == "parse-router-page":
            return cmd_parse_router_page(args)
    except RouterError as err:
        print(f"ルーター: {err}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as err:
        print(f"エラー: {err}", file=sys.stderr)
        return 1
    build_parser().print_help()
    return 1
