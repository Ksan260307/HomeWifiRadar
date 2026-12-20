import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from homewifiradar.macaddr import (
    OuiDatabase,
    import_oui_file,
    is_randomized,
    is_usable,
    normalize,
    update_oui,
)

CSV = (
    "Registry,Assignment,Organization Name,Organization Address\n"
    'MA-L,00005E,"ICANN, IANA Department",somewhere\n'
    "MA-L,0016F5,Example Recorder Co.,somewhere\n"
    "MA-M,0016F51,Longer Prefix Co.,somewhere\n"
    "MA-L,not-hex,Broken Row,somewhere\n"
)


def test_normalize_accepts_common_spellings():
    assert normalize("00-00-5E-00-53-01") == "00:00:5e:00:53:01"
    assert normalize("0:0:5e:0:53:1") == "00:00:5e:00:53:01"  # macOS は先頭の 0 を省く
    assert normalize("00005E005301") == "00:00:5e:00:53:01"
    assert normalize("0000.5e00.5301") == "00:00:5e:00:53:01"


@pytest.mark.parametrize("text", ["", None, "zz:00:00:00:00:00", "00:00:5e:00:53", "00:00:5e:00:53:01:02"])
def test_normalize_rejects_garbage(text):
    assert normalize(text) is None


def test_randomized_bit():
    assert is_randomized("7a:00:00:00:00:01")
    assert is_randomized("02:00:00:00:00:01")
    assert not is_randomized("00:00:5e:00:53:01")
    assert not is_randomized("03:00:00:00:00:01")  # マルチキャストはランダム扱いしない
    assert not is_randomized(None)


def test_usable_excludes_broadcast_multicast_and_zero():
    assert is_usable("00:00:5e:00:53:01")
    assert not is_usable("ff:ff:ff:ff:ff:ff")
    assert not is_usable("01:00:5e:00:00:fb")
    assert not is_usable("00:00:00:00:00:00")
    assert not is_usable(None)


def test_oui_lookup_prefers_longest_prefix():
    db = OuiDatabase.from_csv_text(CSV)
    assert len(db) == 3
    assert db.lookup("00:00:5e:00:53:01") == "ICANN, IANA Department"
    assert db.lookup("00:16:f5:00:00:01") == "Example Recorder Co."
    assert db.lookup("00:16:f5:1a:00:01") == "Longer Prefix Co."
    assert db.lookup("7a:00:00:00:00:01") is None  # ランダムなアドレスにメーカーは無い
    assert db.lookup(None) is None


def test_oui_load_missing_file_is_empty(tmp_path):
    assert len(OuiDatabase.load(tmp_path / "nothing.csv")) == 0


def _serve(body: bytes, status: int = 200):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/oui.csv"


def test_update_oui_downloads_and_saves(tmp_path):
    server, url = _serve(CSV.encode("utf-8"))
    try:
        dest = tmp_path / "data" / "oui.csv"
        assert update_oui(url, dest, min_entries=2) == 3
        assert OuiDatabase.load(dest).lookup("00:16:f5:00:00:01") == "Example Recorder Co."
    finally:
        server.shutdown()
        server.server_close()


def test_update_oui_keeps_old_file_when_data_is_wrong(tmp_path):
    dest = tmp_path / "oui.csv"
    dest.write_text(CSV, encoding="utf-8")
    server, url = _serve(b"<html>not a csv</html>")
    try:
        with pytest.raises(ValueError):
            update_oui(url, dest, min_entries=2)
        assert dest.read_text(encoding="utf-8") == CSV
    finally:
        server.shutdown()
        server.server_close()


def test_update_oui_http_error_explains_manual_import(tmp_path):
    server, url = _serve(b"no", status=418)
    try:
        with pytest.raises(ValueError, match="update-oui --file"):
            update_oui(url, tmp_path / "oui.csv", min_entries=2)
    finally:
        server.shutdown()
        server.server_close()


def test_import_oui_file(tmp_path):
    source = tmp_path / "downloaded.csv"
    source.write_text(CSV, encoding="utf-8")
    dest = tmp_path / "saved" / "oui.csv"
    assert import_oui_file(source, dest, min_entries=2) == 3
    assert dest.exists()
