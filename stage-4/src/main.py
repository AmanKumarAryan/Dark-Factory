"""Exposure service entry point: `python src/main.py` (reads PORT and DATA_DIR)."""
from __future__ import annotations

import gc
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from server import Server  # noqa: E402
from service import Service  # noqa: E402
from store import Store  # noqa: E402


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    service = Service(Store(data_dir))
    gc.collect()
    gc.freeze()                     # the loaded state is long-lived: keep it out of collections
    gc.set_threshold(100_000, 20, 50)
    server = Server(("0.0.0.0", port), service)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
