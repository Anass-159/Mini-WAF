"""Lance la démo, uniquement sur 127.0.0.1 : boutique 9000, WAF 8000, administration 8001."""
import asyncio
import sys
from pathlib import Path

import torch
import uvicorn

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from wafml.ports import CONSOLE, CONSOLE_PORT, PROXY, SHOP, SHOP_PORT, WAF_PORT
from wafml.shop import app as shop
from wafml.waf import HOSTS, load_waf, local_only, make_apps


async def main():
    torch.set_num_threads(4)
    waf = load_waf(ROOT, SHOP)
    proxy, admin, _ = make_apps(waf)

    def server(app, port, life="off"):
        return uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan=life,
                                             server_header=False))

    print(f"Boutique via le WAF : {PROXY}   Simulateur : {CONSOLE}   (Ctrl+C pour arrêter)",
          flush=True)
    await asyncio.gather(server(local_only(shop, HOSTS), SHOP_PORT).serve(), server(proxy, WAF_PORT, "on").serve(),
                         server(admin, CONSOLE_PORT).serve())


if __name__ == "__main__":
    asyncio.run(main())
