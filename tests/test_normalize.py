import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from wafml.normalize import canonical, views


def test_obfuscations():
    assert canonical("%25252527") == "'"
    assert canonical("%u003cscript%u003e") == "<script>"
    assert canonical("&#60;script&#x3e;") == "<script>"
    assert canonical("union/**/select") == "union select"
    assert canonical("/*!50000union*/ select").split() == ["union", "select"]
    assert canonical("\uff1cscript\uff1e") == "<script>"
    assert canonical("sel\0ect") == "select"


def test_plain_text_single_view():
    assert views("GET\n/search\nq=bonjour\n") == ["GET\n/search\nq=bonjour\n"]


def test_newlines_inside_values():
    assert canonical("GET\n/s\nq=1 union\nselect 1\n") == "GET\n/s\nq=1 union select 1\n"
    assert canonical("POST\n/s\n\nq=1 union\n\nselect 1") == "POST\n/s\n\nq=1 union select 1"
