#!/usr/bin/env python3
"""BARN v1.1 receiver demo — authenticated handshake + self-healing stream."""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from barn import run_receiver

try:
    from secrets import SSID, PASSWORD, PSK
except ImportError:
    SSID = ""
    PASSWORD = ""
    PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"


def main():
    run_receiver(PSK, ssid=SSID, password=PASSWORD)


if __name__ == "__main__":
    main()
