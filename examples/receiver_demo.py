#!/usr/bin/env python3
"""Demo de receptor BARN v1.1 (protocolo descontinuado; solo para reproducir la investigacion).

No hay credenciales en el codigo. La configuracion se lee, en este orden, de:
  1. Variables de entorno (CPython): BARN_PSK, BARN_WIFI_SSID, BARN_WIFI_PASSWORD
  2. Un modulo local `local_config` ignorado por git (ver examples/local_config.example.py).
     En MicroPython se copia a la raiz de la placa.
"""

import sys

# CPython: permite `python examples/receiver_demo.py` sin instalar.
# MicroPython / mpremote run: barn/ ya esta en la raiz de la placa, sin ajustes de path.
try:
    import os
    _here = os.path.dirname(os.path.abspath(__file__))
    _root = os.path.dirname(_here)
    if _root and _root not in sys.path:
        sys.path.insert(0, _root)
except (ImportError, AttributeError, NameError, OSError, TypeError):
    pass

from barn import MODE_RESILIENT, MODE_THROUGHPUT, BarnServer


def _setting(name, required=False):
    value = None
    try:
        import os
        value = os.environ.get("BARN_" + name)
    except (ImportError, AttributeError):
        pass
    if value is None:
        try:
            import local_config
            value = getattr(local_config, name, None)
        except ImportError:
            pass
    if required and not value:
        raise SystemExit(
            "Falta %s: defínelo como variable de entorno BARN_%s o en local_config.py" % (name, name)
        )
    return value


PSK = _setting("PSK", required=True)
if isinstance(PSK, str):
    PSK = PSK.encode()
# Solo se usan en MicroPython (en CPython no hay modulo `network`).
SSID = _setting("WIFI_SSID")
PASSWORD = _setting("WIFI_PASSWORD")

# Cambiar a MODE_THROUGHPUT para empaquetado 7x (debe coincidir con el sender).
MODE = MODE_RESILIENT
try:
    import os
    _env = os.environ.get("BARN_MODE", MODE)
    if _env in (MODE_RESILIENT, MODE_THROUGHPUT):
        MODE = _env
except (ImportError, AttributeError):
    pass


def main():
    print("Escuchando mode=%r (debe coincidir con el sender)" % (MODE,))
    BarnServer(PSK, mode=MODE, ssid=SSID, password=PASSWORD).serve_once()


main()
