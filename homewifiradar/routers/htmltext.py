"""HTML を「表のセルはタブ、行や段落は改行」で区切ったテキストにする。

ルーターの画面は機種や版で細かなタグが変わるので、タグの形ではなく
見えている文字の並びで読み取れるようにするための下ごしらえ。
文字入力欄に入っている値（ルーターに付けたコメントなど）は ⟦値⟧ の形で残す。
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

INPUT_OPEN = "\u27e6"
INPUT_CLOSE = "\u27e7"

_BLOCK = {
    "address", "article", "aside", "blockquote", "br", "caption", "dd", "div", "dl", "dt", "fieldset",
    "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "tfoot", "thead", "tr", "ul",
}
_CELL = {"td", "th"}
_SKIP = {"script", "style", "noscript", "template", "title"}


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP:
            self.skip += 1
            return
        if self.skip:
            return
        if tag in _BLOCK:
            self.parts.append("\n")
        elif tag in _CELL:
            self.parts.append("\t")
        elif tag == "input":
            values = {k.lower(): (v or "") for k, v in attrs}
            if values.get("type", "text").lower() in ("text", "") and values.get("value", "").strip():
                self.parts.append(f"{INPUT_OPEN}{values['value'].strip()}{INPUT_CLOSE}")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip:
            return
        if tag in _BLOCK:
            self.parts.append("\n")
        elif tag in _CELL:
            self.parts.append("\t")

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.parts.append(data)


def html_to_text(markup: str) -> str:
    """HTML（またはすでにテキストのもの）を、空行のないテキストにする。"""
    parser = _Extractor()
    parser.feed(markup)
    parser.close()
    lines: list[str] = []
    for line in "".join(parser.parts).replace("\r", "\n").split("\n"):
        line = line.replace("\xa0", " ")
        line = re.sub(r"[ \u3000]+", " ", line)
        line = re.sub(r" *\t[ \t]*", "\t", line).strip(" \t")
        if line:
            lines.append(line)
    return "\n".join(lines)
