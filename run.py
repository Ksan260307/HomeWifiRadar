"""`python run.py` で起動するための入口（引数なしならブラウザの画面が開く）。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from homewifiradar.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
