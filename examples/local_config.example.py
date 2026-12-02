# Copia este archivo a `local_config.py` (en la raiz del repo, o en la raiz de la placa
# MicroPython) y completa tus valores. `local_config.py` esta en .gitignore: no lo subas.
# Alternativa en CPython: variables de entorno BARN_PSK, BARN_TARGET_IP,
# BARN_WIFI_SSID, BARN_WIFI_PASSWORD.

# Clave precompartida de los dos extremos. Genera una aleatoria, por ejemplo:
#   python -c "import secrets; print(secrets.token_hex(32))"
PSK = "REEMPLAZAR-por-una-clave-aleatoria"

# IP del receptor (solo para sender_demo.py). Por defecto 127.0.0.1.
TARGET_IP = "127.0.0.1"

# Wi-Fi (solo nodos MicroPython)
WIFI_SSID = "REEMPLAZAR"
WIFI_PASSWORD = "REEMPLAZAR"
