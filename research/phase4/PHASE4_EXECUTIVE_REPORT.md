# PHASE 4 — Executive Report: BARN v1.1 Validation & Evaluation

**Proyecto:** BARN (*Blind Algebraic Resonance Network*, v1.1)  
**Baseline evaluado:** `barn/core.py`, `barn/session.py`, `barn/wire.py`, `barn/transport.py`, `barn/_native/barn_core.c`, `SPEC_BARN_v1_1.md`, `tests/audit_barn.py` (commit `de04d92` + drift local documentado, **sin ninguna modificación**).  
**Harness aislado:** `research/phase4/` (Python `3.10.4`, `numpy 1.22.3`, `scipy 1.8.0`, `cryptography 43.0.1`).

---

## 1. Pregunta central y respuesta ejecutiva

> **¿Existe una razón técnica, medible y defendible para que BARN siga existiendo como arquitectura de transporte, independientemente de su idea original de confidencialidad?**

**Respuesta basada en evidencia: NO para su mecanismo central (Hénon + SINTON + heal \(O(256)\)). SÍ únicamente —y de forma acotada— para su esqueleto de ingeniería Sans-I/O y framing UDP si se rediseña por completo sobre AEAD estándar y FEC convencional (v1.2).**

1. **En seguridad (Fase 4A):** El núcleo Hénon/SINTON está **roto en la práctica**. Descubrimos y ejecutamos un ataque algebraico de **3 bloques cerrados** (*Guess-and-Determine* 2-ádico sobre `ROTL17`) que reduce la recuperación completa del estado interno de 128 bits de \(2^{64}\) a **\(2^{34}\)** operaciones. En este mismo portátil (Python+NumPy, sin compilador C), el ataque recuperó el estado secreto completo y descifró el 100% del payload oculto de sesiones reales de `BarnSession` (con handshake X25519+HMAC completo) en **`200.2 s`** (`resilient`) y **`184.4 s`** (`throughput`).
2. **En integridad y resiliencia adversarial (Fase 4A):** Un atacante sin clave ni estado puede **truncar el 100% de las sesiones** inyectando un `EOT` falso (`SINTON=0xFFFFFFFFFFFFFFFF`), forjar paquetes válidos aleatorios en `throughput` a tasa **`0.39%` (`2^{-8}`)**, y corromper silenciosamente bytes de payload volteando bits bajos (`0..7` en `resilient`, `100%` silencioso en bits `0..6` durante heal y `256/256` en último paquete antes de `EOT` en ambos modos). Con estado recuperado vía E1, el atacante inyecta plaintext elegido vía `heal` y secuestra el stream con **`100%` de éxito (`64/64`)**.
3. **En transporte (Fase 4B):** Frente a un transporte UDP convencional simple con `ChaCha20-Poly1305 + Block4-XOR FEC` (igualmente Zero-ACK y con seguridad AEAD real), **BARN v1.1 pierde en todas las métricas medidas**:
   - **`resilient`** usa **`6.8×` más ancho de banda** (`12.02 B/B` vs `1.76 B/B`), **`8.8×` más memoria**, **`20–45×` más CPU**, **`18.7×` mayor latencia loopback** (`66.36 ms` vs `3.55 ms`), cae a **`17.5%`** de éxito con `5%` pérdida en `512 B` (vs **`95.0%`** convencional) y muere el **`100%`** de las veces (`0.0%`) ante un paquete reordenado o duplicado (vs **`100%`** convencional).
   - **`throughput`** tiene el mismo overhead (`1.76 B/B`) pero **`0%` tolerancia** a cualquier pérdida (`35%` a `1%` pérdida en `512 B`), **`0%` a reordenamiento/duplicación**, `3.5×` más CPU y `6×` mayor latencia en loopback (`21.14 ms` vs `3.55 ms`).

---

## 2. Principales hallazgos y vulnerabilidades confirmadas

| ID | Hallazgo / Vulnerabilidad | Estado | Evidencia / Métrica |
|---|---|---|---|
| **V1 (T-02)** | **Recuperación ciega de estado 128-bit en \(O(2^{34})\)** mediante ataque 3-bloques sobre `ROTL17` y \(\mathbb{Z}/2^{64}\mathbb{Z}\) | **DEMOSTRADO + EXPERIMENTAL** | `64/64` en 24/32-bit; **100% recuperación exacta en `BarnSession` 64-bit real** en `200.2 s` (`resilient`) y `184.4 s` (`throughput`) |
| **V2 (T-03 / T-12)** | **Inyección de `EOT` no autenticado** (`SINTON = 0xFFFFFFFFFFFFFFFF`, cualquier `seq`) | **DEMOSTRADO + EXPERIMENTAL** | **`64/64` (`100%`)** truncamiento inmediato de sesión con 0 bytes de secreto |
| **V3 (T-03)** | **Corrupción silenciosa por bit-flip en bits bajos** (`0..7` resilient, `0..55` throughput) | **DEMOSTRADO + EXPERIMENTAL** | **`93.9%`** silencio en heal bits `0..7` (`100%` bits `0..6`); **`256/256` (`100%`)** en último paquete antes de `EOT` |
| **V4 (T-03)** | **Aceptación aleatoria en `throughput` de `2^{-8}` (`1/256`)** | **DEMOSTRADO + EXPERIMENTAL** | **`78 / 20,000` (`0.390%`)** paquetes aleatorios aceptados sin error |
| **V5 (T-13)** | **Inyección de plaintext elegido y secuestro de sesión vía `heal` con estado** | **DEMOSTRADO + EXPERIMENTAL** | **`64/64` (`100%`)** inyección exacta; **`32/32`** secuestro total del flujo posterior |
| **V6 (T-05 / T-12)** | **Colapso total ante reordenamiento, duplicados y ráfagas de 2 paquetes** | **DEMOSTRADO + EXPERIMENTAL** | **`0.0%`** tasa de éxito en `reorder_adj`, `duplicate_1` y `burst_2` para A1 y A2 (`100%` en convencional) |
| **V7 (E2 / E5)** | **Cancelación de máscara en diferencial de 1 bit + avalancha de `22/64` bits + colapso de período \(\le O(2^k)\)** | **DEMOSTRADO + EXPERIMENTAL** | Advantage `1.000` (`2000/2000`) en semilla fija; avalancha `22.1/64` bits; ciclos máximos `3·2^{k-2}` (`k=4..16`) |
| **V8 (E2 / E4)** | La entropía `~7.998 bits/byte` y el filtro uniforme `8/16/24-bit` **no** garantizan confidencialidad ni autenticación | **EXPERIMENTAL** | `0/66` tests estadísticos de traza única detectan el fallo mientras E1 rompe el sistema en ~3 min |

---

## 3. Resumen cuantitativo por etapa

### Fase 4A (E1–E5)

- **E1 (`e1_results.json`):** Búsqueda ingenua \(2^{64}\) requiere ~`58.5 años` @ \(10^{10}\) ops/s (prohibitiva), pero nuestro solver 3-bloques colapsa el ataque a **`2^{34}`** (~`3 min` reales en NumPy 8-core, ~`17 s` proyectados en C, ~`1.7 s` en GPU).
- **E2 (`e2_results.json`):** `7 / 75` pruebas significativas tras Holm-Bonferroni — exactamente las `7` pruebas diferenciales de 1 bit sobre semilla fija (`advantage` hasta `1.0`). X25519 efímero aísla sesiones distintas, pero no protege una sesión frente a E1.
- **E3 (`e3_results.json`):** Oráculo online con `S'` aleatorio no es práctico (`0/50,000` en heal; `BarnSession` cierra ante `integrity_error` en bits altos `64/64`), pero flips de bits `0..6` pasan `heal` `64/64` y bit `7` pasa `33/64` (filtrando `x_next[7]`).
- **E4 (`e4_results.json`):** En `256,000,000` evaluaciones aleatorias (`16.4 s`), `0` falsos positivos a 56 bits (cota Clopper-Pearson 95%: `p <= 1.17e-8`), mientras los niveles de 8, 16 y 24 bits coinciden con uniformidad (`999,795`, `3,819`, `16`). La tasa teórica de aceptación falsa del heal completo sigue siendo \(\approx 2^{-48}\) (no \(2^{-56}\)).
- **E5 (`e5_results.json`):** El mapa es una permutación exacta sin punto fijo en 64 bits (`p=0`), con períodos máximos \(3\cdot 2^{k-2}\) (\(p=0\)) y \(2^k\) (\(p=1\)) en \(k=4..16\) (colapso de \(2^{2k}\) a \(O(2^k)\)) y ciclos cortos de longitud `12` y `6`.

### Fase 4B (`transport_results.json`)

- **Emulación (`512 B`):** `C3_Conv_ChaCha_Block4XOR_64B` supera o iguala a BARN en **todos** los escenarios (`100%` en `0%` y `1%` pérdida, `95%` en `5%`, `72.5%` en `10%`, `100%` en `reorder_adj`/`duplicate_1`/`jitter`), manteniendo `1.76 B/B` de overhead y `0.26 ms` de CPU total vs `12.02 B/B` y `5.15–11.95 ms` de `BARN resilient`.
- **Loopback UDP real (`1024 B`, `127.0.0.1`):** `BARN resilient` = `66.36 ms` (`124 kbps`), `BARN throughput` = `21.14 ms` (`388 kbps`), `Conv ChaCha20-Poly1305 Block4-XOR` = **`3.55 ms` (`2,948 kbps`)** con similar tamaño total en cable (`1,899 B` vs `1,864 B` de `throughput`).

---

## 4. Limitaciones de esta fase

1. **Sin compilador C en el host:** no se midió `barn/_native/barn_core.c` compilado; la comparación de CPU/latencia contrapone BARN en Python puro contra `cryptography` (OpenSSL en C), aunque las métricas de **overhead en cable, resiliencia porcentual, tolerancia a reorden/duplicación y ataque \(2^{34}\)** son independientes del lenguaje de ejecución (de hecho, en C el ataque E1 sería ~`20×` más rápido).
2. **MCU:** durante la fase principal no había placa conectada. Después se midieron las primitivas en una Raspberry Pi Pico W (RP2040, MicroPython 1.28.0); ver `PHASE4_TRANSPORT_BENCHMARK.md` §4.1. El handshake DTLS no se pudo medir (§4.2) y el heal `O(256)` no se midió en MCU.
3. **Ataque ciphertext-only (\(2^{42}\)) en `resilient`:** formulado como hipótesis algebraica (\(2^{34}\times 256\)), no ejecutado por presupuesto.

---

## 5. Recomendación arquitectónica final

1. **Retractar y descartar inmediatamente** toda afirmación de confidencialidad o integridad criptográfica asociada a **Hénon**, **`SINTON`** y **heal \(O(256)\)**.
2. **No seguir desarrollando la línea híbrida (`Hénon + AEAD`)**: degrada latencia, CPU y tolerancia UDP (`0%` ante reordenamiento/duplicación) sin aportar valor.
3. **Decisión para BARN v1.2 (dos opciones limpias):**
   - **Opción recomendada si el proyecto continúa como transporte IoT ligero:** conservar la arquitectura **Sans-I/O**, el framing mínimo UDP y el handshake X25519+PSK (endurecido con **HMAC ≥128 bits**, anti-replay y **HKDF-SHA256**), **eliminar Hénon/SINTON/heal**, y usar **`ChaCha20-Poly1305` (RFC 8439) + paridad XOR opcional por bloques** en el data plane.
   - **Opción alternativa si la motivación original era únicamente el transporte caótico:** cerrar la línea en v1.1 documentando los resultados negativos de Fase 4 como contribución de investigación reproducible.

---

### Índice de artefactos generados en `research/phase4/`

- `PHASE4_EXECUTIVE_REPORT.md` (este documento)
- `PHASE4_MATHEMATICAL_VALIDATION.md` (E1–E5 completos)
- `PHASE4_TRANSPORT_BENCHMARK.md` (Fase 4B completa)
- `README.md`, `common.py`, `e1_state_recovery.py`, `e2_distinguishers.py`, `e3_heal_adversarial.py`, `e4_heal_false_positive.py`, `e5_periodicity_structure.py`, `transport_benchmark.py`
- `results/{e1,e2,e3,e4,e5,transport}_results.json`
- `mcu/` (script para la Pico W) y `results/mcu_pico_w.json` (medición en hardware, posterior a la fase principal)

> **Nota de reorganización (posterior al cierre):** `SPEC_BARN_v1_1.md` se movió a `docs/SPEC_BARN_v1_1.md`, los demos, tests y `transport.py` se limpiaron de credenciales, y se eliminaron `PHASE4_ARCHITECTURE_DECISION.md` (hoja de ruta de un proyecto que no continúa; su conclusión está en este informe) y los scripts de los intentos DTLS fallidos. Los experimentos se evaluaron sobre el baseline `de04d92` más los cambios locales descritos arriba.
