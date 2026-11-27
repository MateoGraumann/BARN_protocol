# Copy this file to secrets.py and fill in your local values.
# secrets.py is gitignored and must never be committed.

# Optional: Wi-Fi credentials for embedded MicroPython nodes (rx_barn.py)
SSID = "YOUR_WIFI_SSID"
PASSWORD = "YOUR_WIFI_PASSWORD"

# Target IP of the BARN receiver as seen from the transmitter (tx_barn.py)
# Use 127.0.0.1 for local loopback tests on the same host.
TARGET_IP = "127.0.0.1"

# Pre-shared key for mutual handshake auth (HMAC-SHA256). Keep identical on both peers.
PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"
