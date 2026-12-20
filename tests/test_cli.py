from pathlib import Path

from homewifiradar.cli import display_width, format_table, main

FIXTURE = Path(__file__).parent / "fixtures" / "eo_assocsta.html"


def test_display_width_counts_wide_characters_as_two():
    assert display_width("abc") == 3
    assert display_width("スマホ") == 6
    assert display_width("PS5 ゲーム") == 10


def test_table_columns_line_up_with_japanese_text():
    out = format_table(["種類", "名前"], [["スマホ", "phone"], ["PC", "とても長い名前" * 5]], max_width=10)
    lines = out.splitlines()
    assert display_width(lines[2][: lines[2].index("phone")]) == 8
    assert display_width(lines[3][: lines[3].index("とても")]) == 8
    assert "…" in lines[3]


def test_parse_router_page_command(capsys):
    assert main(["parse-router-page", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "7a:00:00:00:00:01" in out
    assert "android-phone" in out
    assert "5 台" in out


def test_update_oui_from_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HWR_DATA_DIR", str(tmp_path / "data"))
    rows = ["Registry,Assignment,Organization Name,Organization Address"]
    rows += [f"MA-L,{i:06X},Vendor {i},somewhere" for i in range(1200)]
    source = tmp_path / "oui.csv"
    source.write_text("\n".join(rows), encoding="utf-8")
    assert main(["update-oui", "--file", str(source)]) == 0
    assert (tmp_path / "data" / "oui.csv").exists()
    assert "1200 件" in capsys.readouterr().out


def test_update_oui_rejects_wrong_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HWR_DATA_DIR", str(tmp_path / "data"))
    source = tmp_path / "wrong.csv"
    source.write_text("hello", encoding="utf-8")
    assert main(["update-oui", "--file", str(source)]) == 1
    assert "エラー" in capsys.readouterr().err
    assert not (tmp_path / "data" / "oui.csv").exists()
