#!/usr/bin/env python3
"""Desktop app: runs the hub and opens the dashboard in its own window.

Uses pywebview when installed (pip install pywebview); otherwise opens your browser.
"""
import os
import sys
import threading
import time
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import run_hub  # noqa: E402


def main():
    cfg = run_hub.boot()
    run_hub.banner(cfg)
    import uvicorn
    from membrane.server import app

    server = uvicorn.Server(uvicorn.Config(app, host=cfg["bind_host"], port=int(cfg["port"]), log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    time.sleep(1.5)
    url = f"http://127.0.0.1:{cfg['port']}/#token={cfg['token']}"
    try:
        import webview
        webview.create_window("Stellar Membrane", url, width=1360, height=860, background_color="#05060f")
        webview.start()
    except ImportError:
        webbrowser.open(url)
        print("pywebview not installed — opened the dashboard in your browser. Ctrl+C to stop the hub.")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
