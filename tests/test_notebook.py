"""A real Jupyter notebook. What its cells show is saved in the file, which people share."""

import json
import sys

import pytest
from conftest import DB_PASSWORD, GITHUB

nbformat = pytest.importorskip("nbformat")
nbclient = pytest.importorskip("nbclient")
pytest.importorskip("ipykernel")

KEY = "os.environ['GITHUB_TOKEN']"
PICTURE = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
CELLS = {
    "value": KEY,
    "list": f"[{KEY}, os.environ['DB_PASSWORD']]",
    "print": f"print({KEY})",
    "stderr": f"import sys; print({KEY}, file=sys.stderr)",
    "log": f"import logging; logging.warning('key %s', {KEY})",
    "web page": f"from IPython.display import HTML, JSON, Image; HTML('<b>' + {KEY} + '</b>')",
    "json": f"JSON({{'a': [{KEY}]}})",
    "display": f"display({{'token': {KEY}}})",
    "another program": f'!{sys.executable} -c "import os; print({KEY})"',
    "colors": f"print({KEY}[:9] + '\\x1b[1m' + {KEY}[9:] + '\\x1b[0m')",
    "update": f"h = display('x', display_id=True); h.update({KEY})",
    "error": f"raise ValueError('bad key ' + {KEY})",
}


def test_no_key_ends_up_in_a_notebook(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "APPDATA", "PROGRAMDATA", "IPYTHONDIR", "JUPYTER_CONFIG_DIR", "JUPYTER_DATA_DIR", "JUPYTER_RUNTIME_DIR"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    others = ["{'a': 1}", f"import base64; Image(base64.b64decode('{PICTURE}'))", "sealedkeys.stop(); print('off')", KEY]
    code = ["import os, sealedkeys; sealedkeys.start(quiet=True)", *CELLS.values(), *others]
    book = nbformat.v4.new_notebook(cells=[nbformat.v4.new_code_cell(c) for c in code])
    nbclient.NotebookClient(book, timeout=60, kernel_name="python3", allow_errors=True).execute()
    shown = [json.dumps(cell.outputs) for cell in book.cells]
    for name, text in zip(CELLS, shown[1:], strict=False):
        assert "[hidden:GITHUB_TOKEN]" in text, name
        assert GITHUB not in text and GITHUB[9:] not in text, name
    assert DB_PASSWORD[:9] not in shown[2]
    harmless, picture, _, after = shown[-4:]
    assert "{'a': 1}" in harmless and PICTURE in picture and GITHUB in after
