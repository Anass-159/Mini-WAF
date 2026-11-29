"""Ports de la démo : 8000 WAF, 8001 console, 9000 boutique. WAF_PORTS="a,b,c" permet d'en changer (tests)."""
import os

WAF_PORT, CONSOLE_PORT, SHOP_PORT = (int(x) for x in os.environ.get("WAF_PORTS", "8000,8001,9000").split(","))
PROXY, CONSOLE, SHOP = (f"http://127.0.0.1:{p}" for p in (WAF_PORT, CONSOLE_PORT, SHOP_PORT))
