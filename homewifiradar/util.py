"""外部コマンドを動かすための小さな道具。"""

from __future__ import annotations

import base64
import locale
import os
import subprocess

IS_WINDOWS = os.name == "nt"


def decode_output(data: bytes) -> str:
    """コマンドの出力を文字列にする。UTF-8 で読めなければ OS の文字コードで読む。"""
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    encodings = ["oem"] if IS_WINDOWS else []
    encodings.append(locale.getpreferredencoding(False))
    for encoding in encodings:
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def run(cmd: list[str], *, timeout: float = 30.0, env_extra: dict[str, str] | None = None) -> str:
    """コマンドを実行して標準出力を返す。コマンドが無い・失敗したときは空文字を返す。"""
    kwargs: dict = {}
    if IS_WINDOWS:
        # 画面のないアプリから呼んでも、黒い窓が一瞬開かないようにする
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    env = None
    if env_extra:
        env = dict(os.environ)
        env.update(env_extra)
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            env=env,
            **kwargs,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return decode_output(proc.stdout)


def powershell(script: str, *, timeout: float = 30.0, env_extra: dict[str, str] | None = None) -> str:
    """PowerShell のスクリプトを実行して出力（UTF-8）を返す。Windows 以外では空文字。"""
    if not IS_WINDOWS:
        return ""
    full = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$ProgressPreference = 'SilentlyContinue'\n" + script
    )
    encoded = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    return run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        timeout=timeout,
        env_extra=env_extra,
    )
