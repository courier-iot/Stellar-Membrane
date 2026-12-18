#!/usr/bin/env python3
"""Start the Stellar Membrane hub (headless). Use desktop.py for the desktop window."""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from membrane import __version__, config, db, dnsmon, inspector, scheduler  # noqa: E402


def boot():
    cfg = config.load()
    db.conn()
    inspector.ensure_dirs()
    dnsmon.start()
    scheduler.start()
    return cfg


def banner(cfg):
    print(f"\n  ✦ Stellar Membrane hub v{__version__}")
    print(f"  Dashboard : http://<this-pc>:{cfg['port']}/")
    print(f"  Token     : {cfg['token']}")
    print(f"  Data      : {config.DATA_DIR}")
    st = dnsmon.status
    print(f"  DNS       : {'listening on ' + str(st['port']) if st['running'] else st['error']}\n")


def main():
    ap = argparse.ArgumentParser(description="Stellar Membrane hub")
    ap.add_argument("--show-token", action="store_true", help="print the pairing token and exit")
    args = ap.parse_args()
    if args.show_token:
        print(config.load()["token"])
        return
    cfg = boot()
    banner(cfg)
    import uvicorn
    from membrane.server import app
    uvicorn.run(app, host=cfg["bind_host"], port=int(cfg["port"]), log_level="warning")


if __name__ == "__main__":
    main()
