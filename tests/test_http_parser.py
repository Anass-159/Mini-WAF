import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from wafml.http_parser import decode, model_text, parse_raw


def test_get():
    r = parse_raw("GET http://localhost:8080/a.jsp?id=1%27+OR+1=1# HTTP/1.1\nHost: x\n\n")
    assert (r.method, r.path, r.headers["host"]) == ("GET", "/a.jsp", "x")
    assert model_text(r) == "GET\n/a.jsp\nid=1' OR 1=1#\n"


def test_post_crlf():
    r = parse_raw("POST /login HTTP/1.1\r\nHost: x\r\n\r\nq=%3Cscript%3E\r\n")
    assert model_text(r) == "POST\n/login\n\nq=<script>"


def test_double_encoding_and_accents():
    assert decode("%2527") == "'"
    assert decode("Jam%F3n+a%2Bb") == "Jamón a+b"
