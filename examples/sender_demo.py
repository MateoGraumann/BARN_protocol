#!/usr/bin/env python3
"""Demo de emisor BARN v1.1 (protocolo descontinuado; solo para reproducir la investigacion).

No hay credenciales en el codigo. La configuracion se lee, en este orden, de:
  1. Variables de entorno (CPython): BARN_PSK, BARN_TARGET_IP
  2. Un modulo local `local_config` ignorado por git (ver examples/local_config.example.py).
     En MicroPython se copia a la raiz de la placa.
Si no se define TARGET_IP se usa 127.0.0.1 (prueba local).
"""

import sys

try:
    import os
    _here = os.path.dirname(os.path.abspath(__file__))
    _root = os.path.dirname(_here)
    if _root and _root not in sys.path:
        sys.path.insert(0, _root)
except (ImportError, AttributeError, NameError, OSError, TypeError):
    pass

from barn import UDP_PORT, MODE_RESILIENT, MODE_THROUGHPUT, BarnClient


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
TARGET_IP = _setting("TARGET_IP") or "127.0.0.1"

# Cambiar a MODE_THROUGHPUT para empaquetado 7x (debe coincidir con el receiver).
MODE = MODE_RESILIENT
try:
    import os
    _env = os.environ.get("BARN_MODE", MODE)
    if _env in (MODE_RESILIENT, MODE_THROUGHPUT):
        MODE = _env
except (ImportError, AttributeError):
    pass


def main():
    texto = (
        "Mensaje de demostracion BARN v1.1. "
        "Este protocolo NO ofrece confidencialidad: ver research/phase4/."
    )
    print("Usando mode=%r" % (MODE,))
    client = BarnClient(TARGET_IP, PSK, port=UDP_PORT, mode=MODE)
    drop = (15, 42) if MODE == MODE_RESILIENT else None
    client.send(texto, drop_seqs=drop)


main()
