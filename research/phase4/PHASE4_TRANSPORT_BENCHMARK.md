# PHASE 4B — Evaluación Comparativa de Transporte (BARN v1.1 vs Alternativas)

**Script:** `research/phase4/transport_benchmark.py` | **Resultados:** `research/phase4/results/transport_results.json`.  
**Regla de rigor:** Los resultados de emulación determinista de red y los de sockets UDP reales (`127.0.0.1`) se reportan en secciones estrictamente separadas.

---

## 1. Configuraciones comparadas

Todas las configuraciones transportaron exactamente los mismos payloads (`64 B` y `512 B` en emulación; `1024 B` en loopback UDP real):

| ID | Descripción | Seguridad data plane | Chunk / datagrama | Recuperación |
|---|---|---|---|---|
| **A1** | **BARN v1.1 `resilient`** (sin modificar) | Ninguna (roto en \(2^{34}\), bits bajos silenciosos) | `1 B / 12 B` (`8.3%`) + EOT 12B | Heal \(O(256)\) (solo 1 pérdida aislada) |
| **A2** | **BARN v1.1 `throughput`** (sin modificar) | Ninguna (roto en \(2^{34}\), forgery \(2^{-8}\)) | `7 B / 12 B` (`58.3%`) + EOT 12B | Ninguna |
| **B1** | **Híbrido: BARN framing + Hénon + Poly1305** | Tag AEAD 16B sobre `SEQ‖SINTON` (sigue dependiendo del orden secuencial de Hénon; confidencialidad aún recae en Hénon si no se cifra payload aparte) | `7 B / 28 B` | Ninguna (como A2) |
| **B2** | **BARN framing + ChaCha20-Poly1305 (sin Hénon)** | **AEAD estándar RFC 8439** | `7 B / 31 B` (`!II` AAD + 7B ct + 16B tag) | Tolerancia total a reorden/duplicación |
| **C2** | **UDP convencional + ChaCha20-Poly1305 + Piggyback XOR (`7 B/pkt`)** | **AEAD estándar RFC 8439** | `7 B`: 8B AAD + 1B len + 7B payload + 7B XOR parity + 16B tag = `39 B` | **Zero-ACK**: recupera cualquier pérdida aislada, tolera reorden/duplicación |
| **C3** | **UDP convencional + ChaCha20-Poly1305 + Block4 XOR-FEC (`64 B/pkt`)** | **AEAD estándar RFC 8439** | `64 B/slot`, 4 datos + 1 paridad XOR (overhead `25%`) | **Zero-ACK**: recupera hasta 1 pérdida por bloque de 5 + reorden + duplicación |
| **C1** | **UDP convencional + ChaCha20-Poly1305 + ARQ 1-retry (`64 B/pkt`)** | **AEAD estándar RFC 8439** | `64 B` + 8B AAD + 16B tag = `88 B` + retransmisión puntual | 100% ante ráfagas, reorden y duplicación (requiere canal de retorno ACK/NACK) |

---

## 2. Resultados en emulador determinista de red (**EXPERIMENTAL**)

**Configuración:** 40 ensayos por escenario y configuración; semillas reproducibles (`deterministic_rng`); sin `sleep` artificiales.

### 2.1 Escenarios de red — Payload `512 B` (tasa de reconstrucción exacta 100% / overhead bytes-por-byte útil / CPU total)

| Escenario | A1 BARN `resilient` | A2 BARN `throughput` | B1 Hénon+AEAD | B2 Frame+AEAD | C2 PiggyXOR 7B | C3 Block4XOR 64B | C1 ARQ 64B (1-RTT) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **loss 0%** | 100% (`12.02 B/B`, `5.15 ms`) | 100% (`1.76 B/B`, `0.93 ms`) | 100% (`4.05 B/B`, `1.66 ms`) | 100% (`4.47 B/B`, `0.98 ms`) | 100% (`5.64 B/B`, `1.25 ms`) | **100% (`1.76 B/B`, `0.26 ms`)** | 100% (`1.38 B/B`, `0.12 ms`) |
| **loss 1%** | 95.0% (`7.32 ms`) | 35.0% | 35.0% | 35.0% | 95.0% | **100%** (`1.76 B/B`, `0.26 ms`) | 100% (`1.39 B/B`) |
| **loss 5%** | 17.5% (`11.95 ms`) | 0.0% | 0.0% | 0.0% | 90.0% | **95.0%** (`1.76 B/B`, `0.28 ms`) | 100% (`1.46 B/B`) |
| **loss 10%** | 2.5% (`8.45 ms`) | 0.0% | 0.0% | 0.0% | 57.5% | **72.5%** (`1.76 B/B`, `0.27 ms`) | 100% (`1.57 B/B`) |
| **burst 2** | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | **7.5%** (cuando cae en frontera de bloque) | 100% (`1.73 B/B`) |
| **burst 3** | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 100% (`1.91 B/B`) |
| **reorder adj** | **0.0%** (mata sesión) | **0.0%** (mata sesión) | **0.0%** (mata sesión) | **100%** | **100%** | **100%** | **100%** |
| **duplicate 1** | **0.0%** (mata sesión) | **0.0%** (mata sesión) | **0.0%** (mata sesión) | **100%** | **100%** | **100%** | **100%** |
| **jitter (reord. ventana)** | **0.0%** (mata sesión) | **0.0%** (mata sesión) | **0.0%** (mata sesión) | **100%** | **100%** | **100%** | **100%** |

### 2.2 Escenarios de red — Payload corto IoT `64 B` (**EXPERIMENTAL**)

- **`loss_1pct`:** A1 `resilient` = **100%** (`12.19 B/B`, `0.99 ms`), A2 `throughput` = `92.5%` (`2.06 B/B`), C2 = **100%** (`6.09 B/B`, `0.17 ms`), C3 = **100%** (`2.81 B/B`, `0.056 ms`).
- **`loss_5pct`:** A1 = `85.0%` (`2.44 ms`), A2 = `50.0%`, C2 = `87.5%` (`0.21 ms`), **C3 = `100%` (`0.066 ms`)**.
- **`loss_10pct`:** A1 = `50.0%` (`2.71 ms`), A2 = `35.0%`, C2 = `85.0%`, **C3 = `97.5%`**.
- **`burst_2`:** A1/A2/B1/B2/C2 = `0.0%`, **C3 = `100%`** **Artefacto de benchmark:** en `64 B` el emulador no aplica el burst cuando el envío tiene `n <= 3` paquetes (C3 usa 2 paquetes: 1 de datos y 1 de paridad), así que el `100%` de C3 en `64 B` **no es evidencia de resistencia a bursts** y no debe citarse. En `512 B` (10 paquetes en C3) el burst sí se aplica: C3 recupera `7.5%` de los envíos, cuando las 2 pérdidas caen a ambos lados de un límite de bloque, mientras A1 queda en `0%`.
- **`reorder_adj` / `duplicate_1` / `jitter_variable`:** **A1, A2 y B1 fallaron el `100%` de los envíos (`0.0%` excepto `22.5%` en `A2/B1` `64 B` cuando `jitter` al 15% por suerte no permutó ningún par)**, mientras **B2, C1, C2 y C3 obtuvieron `100%` en todos**.

### 2.3 Análisis específico del heal (Preguntas de §5.4)

1. **¿Cuántas pérdidas tolera realmente?** Solo pérdidas estrictamente **no consecutivas** (espaciadas al menos por 1 paquete recibido en orden). Incluso así, en 512 B (512 paquetes) con `5%` de pérdida aleatoria, la probabilidad de que aparezcan 2 pérdidas seguidas o seguidas por desorden colapsa el éxito de A1 al **`17.5%`** (y al **`2.5%`** con `10%` de pérdida). En contraste, `C2` (7B/pkt con piggyback XOR) envía 7× menos paquetes y logra **`90.0%`** a `5%` de pérdida y **`57.5%`** a `10%` de pérdida, con la mitad del overhead (`5.64 B/B` vs `12.02 B/B`) y **AEAD completo**.
2. **¿Qué ocurre con dos pérdidas consecutivas?** **DEMOSTRADO (`barn/session.py:271-275`) + EXPERIMENTAL (`0.0%` éxito):** `seq == expected_seq + 2` dispara `error` y **mata permanentemente la sesión (`self.active = False`)**.
3. **¿Qué ocurre ante pérdidas y reordenamientos combinados (o reordenamiento solo)?** **DEMOSTRADO (`barn/session.py:248-275`) + EXPERIMENTAL:**
   - Si el paquete `n+1` llega antes que `n`, en `resilient` `BarnSession` cree que `n` se perdió, ejecuta `heal` (`expected_seq += 2`), y cuando `n` llega un milisegundo después, `n < expected_seq` cae en `unrecoverable gap` y **cierra permanentemente la sesión (`0.0%` en `reorder_adj`)**.
   - Lo mismo ocurre ante un único paquete duplicado UDP (`duplicate_1`: **`0.0%`**).
4. **Costo de recuperación y resincronización:** No existe resincronización tras `active = False`. Se requiere un **nuevo handshake X25519+HMAC** (`44 B + 44 B`, `9.5 ms` en Python puro) y retransmisión desde cero a nivel de aplicación.
5. **Aceptación incorrecta:** Como se demostró en **E3**, una modificación en bits bajos (`0..7`) pasa el heal (`93.9%` promedio en bits 0..7) produciendo **corrupción silenciosa** en el byte reconstruido y desincronización fatal en pasos posteriores (o impunidad total si ocurre antes de `EOT`).

---

## 3. Mediciones en UDP Loopback Real (`127.0.0.1`) (**EXPERIMENTAL**)

**Configuración:** `1024 B` por sesión, 15 corridas completas (incluyendo handshake efímero, envío de todos los datagramas y EOT, sin `sleep` artificiales), en sockets reales del SO Windows.

| Arquitectura | Bytes totales en cable (incl. HS) | Latencia media | p95 | p99 | Goodput medio |
|---|---:|---:|---:|---:|---:|
| **BARN v1.1 `resilient`** (Python puro) | `12,388 B` (`12.10 B/B`) | `66.36 ms` | `76.08 ms` | `76.77 ms` | `124.0 kbps` |
| **BARN v1.1 `throughput`** (Python puro) | `1,864 B` (`1.82 B/B`) | `21.14 ms` | `22.83 ms` | `23.32 ms` | `388.4 kbps` |
| **Conv. `ChaCha20-Poly1305 + Block4-XOR`** (OpenSSL C) | `1,899 B` (`1.85 B/B`) | **`3.55 ms`** | **`7.19 ms`** | **`14.05 ms`** | **`2,948.5 kbps`** |

*(Nota metodológica justa: los `21.14 ms` de `BARN_throughput` incluyen ~`9.5 ms` de X25519 Python puro en el handshake frente a ~`0.30 ms` de OpenSSL X25519 en `Conv`, y ~`11.6 ms` de encoding/syscalls de ~147 datagramas vs ~20 datagramas de `Conv`.)*

---

## 4. Microbenchmarks y límites de hardware limitado (**EXPERIMENTAL** / límites)

| Operación / métrica | Valor medido en host | Comentario de validez / límite |
|---|---:|---|
| Handshake par X25519+HMAC (`BarnSession` Python puro) | `9.51 ms` | CPython x86_64; en ARM Cortex-M0+ (RP2040) será órdenes de magnitud más lento (~hundreds of ms / s). |
| Handshake par X25519+HKDF (`cryptography` OpenSSL C) | `0.30 ms` | **31.5× más rápido** que Python puro en este host. |
| Paso Hénon (`step_henon` Python puro) | `1.95 µs` | Sin `barn_core.dll` (no hay compilador C en el host). |
| Heal \(O(256)\) (`heal_single_packet_loss` Python puro) | `514.3 µs` | En `SPEC_BARN_v1_1.md` se cita ~`12 ms` en RP2040 MicroPython (no verificable aquí: no hay MCU conectado). |
| `ChaCha20Poly1305.encrypt` (`7 B` / `64 B`, OpenSSL C) | `4.65 µs` / `4.41 µs` | Incluye costo de binding Python→C; por byte útil en `64 B` equivale a **`0.069 µs/byte`**. |
| Pico de memoria (`tracemalloc`, `encode_bytes(1024 B)`) | `56,699 B` (`resilient`) / `9,629 B` (`throughput`) / `6,408 B` (`Conv Block4`) | `resilient` consume **8.8× más RAM** que `Conv Block4` porque materializa una lista de `1024` objetos `bytes` de 12B. |

### Limitaciones de la evaluación de hardware

- **No disponible compilador C (`gcc`/`clang`/`cl`):** no se pudo compilar `barn/_native/barn_core.c` ni medir su aceleración real frente a ChaCha20-Poly1305 en C puro.
- **Microcontrolador (Raspberry Pi Pico W, RP2040):** ya se midieron primitivas en hardware real (ver §4.1). Siguen sin medirse en MCU el heal `O(256)` y el handshake DTLS (ver §4.2). El `~12 ms` del heal citado en `SPEC_BARN_v1_1.md` **no está verificado**. No obstante, **la desventaja estructural de BARN `resilient` (`12.02 B/B`, `12×` más paquetes UDP/radio Wi-Fi, 0% tolerancia a duplicados y reorden)** es **independiente de si el mapa corre en Python o en C99**: transmitir `12×` más paquetes por aire en IoT penaliza directamente radio airtime, batería y colisiones.

---

### 4.1 Medición en hardware real: Raspberry Pi Pico W (**MEDIDO**)

Placa: Raspberry Pi Pico W con RP2040 a 125 MHz, MicroPython 1.28.0, `gc.mem_free()` ≈ `181 KB` al inicio. Script: `research/phase4/mcu/bench_mcu.py` (ejecutado con `research/phase4/mcu/run_on_device.py`). Datos crudos: `research/phase4/results/mcu_pico_w.json`. Mediana de 3 corridas.

**Validación antes de medir:** las implementaciones en Python puro de X25519, ChaCha20 y Poly1305 pasaron los vectores oficiales de RFC 7748 §6.1 y RFC 8439 §2.3.2 y §2.5.2.

| Operación | Mediana | Rendimiento |
|---|---:|---:|
| X25519, una multiplicación escalar (Python puro) | `624.8 ms` | ~1.6 ops/s |
| ChaCha20-Poly1305 seal, `64 B` (Python puro) | `93.8 ms` | ~0.7 KB/s |
| ChaCha20-Poly1305 seal, `512 B` (Python puro) | `436.3 ms` | ~1.2 KB/s |
| ChaCha20 (xor), `512 B` (Python puro) | `379.8 ms` | ~1.3 KB/s |
| Poly1305, `512 B` (Python puro) | `11.0 ms` | ~46 KB/s |
| Paso Hénon, modo resiliente, 2000 pasos (2000 B de salida) | `649.6 ms` | ~3.1 KB/s |
| Paso Hénon, modo throughput, 2000 pasos (14000 B de salida) | `991.2 ms` | ~14.1 KB/s |
| AES-CBC nativo en C (`cryptolib`), `4096 B` | `5.3 ms` | ~767 KB/s |
| `ssl.SSLContext(PROTOCOL_DTLS_CLIENT)` | `1984 B` de RAM | sin handshake |

**Cómo leer estos números:**

- **Python puro frente a C no es comparación de algoritmos.** `aes_cbc` es C nativo y ChaCha20 es Python puro. La diferencia (~570×) mide el costo de implementar en Python frente al firmware, no la fortaleza de cada cifrado.
- **CTR no está disponible** en esta build de `cryptolib` (`ValueError('mode')`), así que la referencia en C es CBC.
- **Hénon** se midió con una implementación fiel a la especificación de BARN v1.1 (`p = 0`), **no** con el código de `/barn` que está en la placa.
- **Viabilidad para el nicho 1:** con Python puro, un mensaje de `64 B` cada 10 s ocupa ~1 % del CPU; `512 B` por segundo ocuparía ~44 %. El handshake cuesta al menos una multiplicación X25519 por lado (~0.6 s cada una), una sola vez por sesión.

### 4.2 Handshake DTLS 1.2 en hardware: **NO MEDIDO**

Objetivo: medir el handshake DTLS entre la Pico W y un servidor/cliente OpenSSL en la PC, para comparar con el handshake de BARN. **No se obtuvo ninguna medición válida.** Intentos:

| Intento | Configuración | Resultado |
|---|---|---|
| A | Servidor OpenSSL 1.1.1q (Git for Windows) en la PC; Pico como cliente | El servidor escribe ServerHello pero **falla al escribir el mensaje Certificate** (`error in SSLv3/TLS write certificate`). Mismo fallo con certificado EC y RSA y con MTU `512`. |
| B | Servidor OpenSSL 3.3.7 en contenedor Docker (`alpine:3.20`, UDP `4433` publicado); Pico como cliente | El servidor recibe el ClientHello y responde HelloVerifyRequest, pero la Pico agota su timeout (`OSError(110)`) en 5 de 5 intentos. |
| C | Mismo contenedor; cliente OpenSSL 1.1.1q de la PC por LAN y por loopback | El cliente nunca procesa el HelloVerifyRequest. Falla igual por loopback, así que el problema no es la red física. |
| D | Pico como servidor (`ussl`, `PROTOCOL_DTLS_SERVER`) con cliente OpenSSL de la PC | Con PEM, `load_cert_chain` rechaza el archivo (`invalid key`), tanto para EC como para RSA. Con DER carga. Pero `wrap_socket` **no acepta `client_id`** en esta build (la documentación de MicroPython lo describe) y, sin él, falla con `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`. |

**Lo que sí quedó verificado:** el enlace UDP directo entre la Pico y la PC funciona en ambos sentidos (la PC recibió un datagrama de la placa y la placa recibió uno de la PC). El bloqueo está en el handshake DTLS, no en la red.

**Pendiente:** completar el handshake requiere un servidor DTLS que funcione en esta PC (por ejemplo, un Linux nativo o una VM) o una build de MicroPython con soporte de `client_id`. Los scripts y los registros de estos intentos se eliminaron del repo al cerrar el proyecto, porque no produjeron ninguna medición.

---

## 5. Veredicto de transporte (Fase 4B)

**EXPERIMENTAL + DEMOSTRADO:** BARN v1.1 **no ofrece ninguna ventaja técnica medible** frente a un transporte UDP convencional simple con `ChaCha20-Poly1305` y paridad XOR por bloques (`C3`, o piggyback XOR `C2`):

- **Frente a `resilient`:** `C3` iguala o supera la recuperación en pérdidas aleatorias (`95%` vs `17.5%` en `512B @ 5%`), consume **6.8× menos ancho de banda** (`1.76 B/B` vs `12.02 B/B`), **8.8× menos RAM**, **20–45× menos CPU**, **19× menor latencia**, soporta **reordenamiento y duplicación** (`100%` vs `0%`), y provee **AEAD real**. Incluso a tamaño mínimo de chunk (`7 B`), `C2_PiggyXOR` duplica la eficiencia de `resilient` (`5.64 B/B` vs `12.02 B/B`) con mucha mayor resiliencia (`90%` vs `17.5%` @ 5% pérdida).
- **Frente a `throughput`:** `C3` tiene **idéntico overhead de red (`1.76 B/B`)** en mensajes de `512 B`, **3.5× menor CPU**, **6× menor latencia loopback**, **sí recupera pérdidas aisladas**, **sí tolera reordenamiento y duplicación**, y **sí protege confidencialidad e integridad**.
