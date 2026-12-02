# BARN — un transporte UDP basado en el mapa de Hénon, y por qué no funciona

> **Proyecto cerrado. No usar para seguridad.** BARN v1.1 se diseñó para ocultar datos con un mapa caótico de Hénon sobre `Z/2^64`. La Fase 4 de investigación demostró que **no ofrece confidencialidad ni integridad** y que un transporte convencional lo supera en todas las métricas medidas. Este repositorio se conserva como **resultado negativo reproducible**.
>
> **TL;DR (EN):** BARN v1.1 was a UDP transport that hid data behind a Hénon-map keystream. The internal 128-bit state is recoverable in ~2^34 operations from known plaintext (about 200 s on a laptop), the framing has no authentication, and plain ChaCha20-Poly1305 with XOR parity beats it on bandwidth, CPU, latency and loss/reorder tolerance. Kept as a reproducible negative result.

---

## Qué era BARN

Un protocolo `Zero-ACK` sobre UDP, para CPython y MicroPython, que mezclaba:

- un mapa de Hénon modular `x' = (1 − A·x² + y + p) mod 2^64` con una proyección no lineal (`SINTON`) para "ocultar" el estado;
- un mecanismo de auto-reparación `O(256)` ante la pérdida de un paquete (`heal`);
- un handshake con X25519 efímero y HMAC-SHA256 con clave precompartida para derivar las semillas.

El diseño es Sans-I/O: `core`, `wire` y `session` no usan sockets; el UDP vive en `transport`.

## Qué se encontró

Resultados medidos en [`research/phase4/`](research/phase4/PHASE4_EXECUTIVE_REPORT.md) (Python 3.10, NumPy 1.22.3, 8 núcleos lógicos):

| Hallazgo | Resultado medido |
| :--- | :--- |
| Recuperación del estado interno de 128 bits (texto plano conocido, 2–3 paquetes consecutivos) | `2^34` operaciones; sesiones reales descifradas por completo en `200.2 s` (resiliente) y `184.4 s` (throughput) |
| `EOT` falso sin clave ni estado | Trunca el `100 %` de las sesiones (`64/64`) |
| Paquetes aleatorios en modo `throughput` | Aceptados `78/20 000` (`0.39 %`, ~`2^-8`) |
| Inyección de texto elegido vía `heal` con el estado recuperado | `64/64`; secuestro del flujo posterior `32/32` |
| Tolerancia a reordenamiento o duplicado | `0 %` en BARN frente a `100 %` en el transporte convencional |
| Overhead en cable | `12.02 B/B` (resiliente) frente a `1.76 B/B` (ChaCha20-Poly1305 + paridad XOR) |
| Latencia en UDP loopback (`1024 B`) | `66.36 ms` (resiliente) frente a `3.55 ms` (convencional) |
| Pruebas estadísticas sobre una sola traza (entropía, correlaciones) | `0/66` detectan el fallo; solo los 7 diferenciales de 1 bit con semilla fija lo detectan |

La conclusión de fondo: que la salida *parezca* aleatoria (entropía ~`7.9 bits/byte`) no implica seguridad. La literatura ya lo advertía para criptosistemas basados en caos: Alvarez & Li, *Some basic cryptographic requirements for chaos-based cryptosystems*, Int. J. Bifurcation and Chaos 16(8):2129–2151 (2006), [DOI 10.1142/S0218127406015970](https://doi.org/10.1142/S0218127406015970).

### Medición en hardware real (Raspberry Pi Pico W, RP2040 a 125 MHz, MicroPython 1.28.0)

| Operación (Python puro salvo indicación) | Tiempo medido |
| :--- | ---: |
| X25519, una multiplicación escalar | `625 ms` |
| ChaCha20-Poly1305 seal, `64 B` / `512 B` | `94 ms` / `436 ms` |
| Hénon, 2000 pasos (resiliente / throughput) | `650 ms` / `991 ms` |
| AES-CBC nativo en C (`cryptolib`), `4096 B` | `5.3 ms` |

Las implementaciones se validaron con los vectores de RFC 7748 y RFC 8439 antes de medir. Python puro frente a C compara implementaciones, no algoritmos. Detalle y límites en [`PHASE4_TRANSPORT_BENCHMARK.md`](research/phase4/PHASE4_TRANSPORT_BENCHMARK.md) (§4.1 y §4.2).

### Limitaciones del estudio

- No se compiló el acelerador en C (`barn/_native/`): no había compilador en el host. Las comparaciones de CPU y latencia enfrentan BARN en Python puro con OpenSSL en C.
- El handshake DTLS en la placa **no se pudo medir** (ver §4.2 del informe de transporte).
- El ataque de solo texto cifrado en modo resiliente se formuló, pero no se ejecutó.

## Estructura del repositorio

```
barn/                 implementación de referencia de BARN v1.1 (descontinuada)
  _native/            acelerador opcional en C99 (sin compilar en las mediciones)
docs/
  SPEC_BARN_v1_1.md   especificación original, con aviso de retractación
examples/             demos de emisor/receptor (sin credenciales en el código)
tests/                comprobaciones funcionales (no son una auditoría de seguridad)
research/
  requirements.txt    dependencias de los experimentos
  phase4/             informes, experimentos E1–E5, benchmark de transporte y mediciones MCU
    results/          resultados en JSON
    mcu/              scripts para la Pico W
```

## Reproducir

```bash
pip install -e .                      # el paquete no tiene dependencias
python -m tests.audit_barn            # comprobaciones funcionales

pip install -r research/requirements.txt
python -m research.phase4.e1_state_recovery --full-64bit   # ~3 min con 8 núcleos
python -m research.phase4.e2_distinguishers
python -m research.phase4.e3_heal_adversarial
python -m research.phase4.e4_heal_false_positive
python -m research.phase4.e5_periodicity_structure
python -m research.phase4.transport_benchmark
```

Los experimentos se evaluaron sobre el commit `de04d92` más cambios locales sin commitear, documentados en [`research/phase4/README.md`](research/phase4/README.md). Los resultados se guardan en `research/phase4/results/`.

## Demos

Los demos no contienen credenciales. Define la clave por variable de entorno o copia `examples/local_config.example.py` a `local_config.py` (ignorado por git):

```bash
export BARN_PSK="$(python -c 'import secrets; print(secrets.token_hex(32))')"   # Windows: set BARN_PSK=...
python examples/receiver_demo.py      # terminal 1
python examples/sender_demo.py        # terminal 2 (BARN_TARGET_IP, por defecto 127.0.0.1)
```

El sender y el receiver deben usar el mismo `BARN_PSK` y el mismo `BARN_MODE` (`resilient` o `throughput`). Son demos del protocolo roto, no una forma de cifrar nada.

## Si te interesa seguir

La recomendación técnica del estudio (ver [`PHASE4_EXECUTIVE_REPORT.md`](research/phase4/PHASE4_EXECUTIVE_REPORT.md)) es descartar Hénon/SINTON/heal y, si se quisiera un transporte IoT ligero, usar ChaCha20-Poly1305 (RFC 8439) con X25519 y HKDF, y paridad XOR opcional. Ese espacio ya está cubierto por DTLS 1.3, CoAP+OSCORE, QUIC y WireGuard, así que no se continuó.

## Licencia

MIT — ver [`LICENSE`](LICENSE).
