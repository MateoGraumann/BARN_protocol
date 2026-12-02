# PHASE 4A — Validación Matemática y Criptográfica (E1–E5)

**Baseline auditado:** BARN v1.1 (`barn/core.py`, `barn/session.py`, `barn/wire.py`, `barn/_native/barn_core.c`, `SPEC_BARN_v1_1.md`).  
**Estado de ejecución:** Todos los experimentos **E1, E2, E3, E4 y E5** fueron ejecutados en código Python/NumPy/SciPy aislado en `research/phase4/` sin modificar BARN v1.1.  
**Taxonomía obligatoria:** **DEMOSTRADO** | **EXPERIMENTAL** | **HIPÓTESIS** | **INCONCLUSIVE**.

---

## 0. Inspección previa del código vs. especificación

1. **Verificación de ecuaciones (`barn/core.py:66-82`, `barn/_native/barn_core.c:34-66`):**
   - `x_{n+1} = (1 - A * x_n^2 + y_n + p_n) mod 2^64`
   - `y_{n+1} = (B * x_n) mod 2^64`
   - `S_{n+1} = x_{n+1} XOR ROTL64((y_{n+1} * PHI64) mod 2^64, 17)`
   - Constantes exactas: `A = 1400003`, `B = 300007`, `PHI64 = 0x9E3779B97F4A7C15`, `ROT_BITS = 17`.
   - **DEMOSTRADO:** Como `B` y `PHI64` son impares en \(\mathbb{Z}/2^{64}\mathbb{Z}\), su producto \(K = (B \cdot \phi_{64}) \bmod 2^{64} = \mathtt{0xD68C0B4E40BD1117}\) es impar (invertible \(\bmod 2^k\) para todo \(k\)). Por ende \(x_{n+1} = S_{n+1} \oplus \mathrm{ROTL}_{64}((K x_n)\bmod 2^{64}, 17)\).
   - **EXPERIMENTAL (`e1_results.json`):** `verify_derived_equation(2000)` obtuvo `2000 / 2000` coincidencias exactas bit a bit contra `step_henon`.
2. **Discrepancias código vs `SPEC_BARN_v1_1.md`:**
   - **DEMOSTRADO (`barn/session.py:181-189`):** El código local incorpora un caché de reintento de handshake (`_peer_pub_a`, `_hs_reply`) no descrito aún en `SPEC_BARN_v1_1.md`.
   - **DEMOSTRADO (`barn/session.py:215-218`):** `is_eot(sinton)` (`SINTON = 0xFFFFFFFFFFFFFFFF`) se procesa **antes** de verificar `seq == expected_seq`, sin autenticación ni estado.
   - **DEMOSTRADO (`barn/session.py:271-275`):** Cualquier paquete con `seq < expected_seq` (duplicado o reordenado atrasado) dispara `unrecoverable gap` y fija `self.active = False`.
   - **DEMOSTRADO (`barn/core.py:250-289`):** El backend nativo C99 no está compilado en este host (`compiler: (None, None)`), por lo que todas las mediciones de BARN corresponden al backend Python puro.

---

## 1. E1 — Known-Plaintext State Recovery (T-02)

**Script:** `research/phase4/e1_state_recovery.py` | **Resultados:** `research/phase4/results/e1_results.json`.

### 1.1 Qué se intenta demostrar o refutar

Evaluar la hipótesis heredada de Fase 3: si la ecuación de known-plaintext (que colapsa el secreto a una incógnita \(x_n \in \mathbb{Z}/2^{64}\mathbb{Z}\)) resiste recuperación práctica o si existe un ataque algebraico que reduzca el espacio muy por debajo de \(2^{64}\).

### 1.2 Descubrimiento algebraico (E1-B): Ataque Guess-and-Determine de 3 bloques cerrados

**DEMOSTRADO (Reducción exacta de \(2^{128}\) y \(2^{64}\) a \(2^{34}\)):**  
Sean observados dos sintones consecutivos \((S_{n+1}, S_{n+2})\) y conocido un único símbolo de plaintext \(p_{n+1}\) (1 byte en `resilient` o 1 chunk de 7 bytes en `throughput`). Fijando únicamente los \(2 \cdot 17 = 34\) bits bajos:
\[
u_0 = x_n[0..16] \in [0, 2^{17}), \qquad u_1 = x_{n+1}[0..16] \in [0, 2^{17}),
\]
los 47 bits superiores de \(x_n\) quedan **determinados unívocamente sin ramificación** en tres pasos modulares cerrados:

1. **Bloque 1 (bits \(17..33\) de \(x_n\)):**
   \[
   v_1 = \bigl((S_{n+1} \gg 17) \oplus (K u_0)\bigr) \bmod 2^{17}, \quad
   \tilde x_{n+1}^{(34)} = u_1 + 2^{17} v_1,
   \]
   \[
   z_1 = B^{-1} \cdot \Bigl(\bigl((S_{n+2} \gg 17) \oplus (K u_1)\bigr) - \bigl\lfloor (1 - A(\tilde x_{n+1}^{(34)})^2 + B u_0 + p_{n+1}) \bmod 2^{34} / 2^{17}\bigr\rfloor\Bigr) \bmod 2^{17},
   \]
   donde \(x_n[0..33] = u_0 + 2^{17} z_1\).
2. **Bloque 2 (bits \(34..46\) de \(x_n\), ancho \(64 - 3\cdot 17 = 13\) bits):**
   Usando \(x_n[0..33]\) se obtiene \(x_{n+1}[0..46]\) exacto, y análogamente \(z_2 = x_n[34..46]\) en una sola multiplicación por \(B^{-1} \bmod 2^{13}\).
3. **Bloque 3 (bits \(47..63\) de \(x_n\), ancho 17 bits):**
   Como \(u_1 = (S_{n+1} \bmod 2^{17}) \oplus (K x_n)[47..63]\), escribiendo \(x_n = x_n[0..46] + 2^{47} H\):
   \[
   H = K^{-1} \cdot \Bigl(\bigl((u_1 \oplus (S_{n+1} \bmod 2^{17})) - \lfloor (K x_n[0..46] \bmod 2^{64})/2^{47}\rfloor\bigr)\Bigr) \bmod 2^{17}.
   \]

Con esto se verifica \(S_{n+2}\) completo (34 bits restantes; filtro \(2^{-34}\)) y se confirma con \(S_{n+3}\) (o con el dominio válido \(\delta\) si no se conoce \(p_{n+2}\)), recuperando \(x_{n+1}, y_{n+1} = B x_n \bmod 2^{64}\) —el estado interno completo de 128 bits— y permitiendo descifrar todo el tráfico posterior.

### 1.3 Resultados experimentales de E1

| Subexperimento | Parámetros | Resultado medido (**EXPERIMENTAL**) |
|---|---|---|
| **Part A** — Búsqueda exhaustiva \(2^{64}\) (Python 1-core) | 200,000 evals | `405,941 evals/s` \(\rightarrow\) \(2^{64}\) \(\approx 5.26 \times 10^8\) días (prohibitivo) |
| **Part A** — Búsqueda exhaustiva \(2^{64}\) (NumPy 1-core) | 7,995,392 evals | `6.18e7 evals/s` \(\rightarrow\) \(2^{64}\) \(\approx 3.46 \times 10^6\) días (`~58.5 años` @ \(10^{10}\) C 8-core; `~5.85 años` @ \(10^{11}\) GPU) |
| **Part B1** — Exactitud 3-bloques (64 sesiones, ambos modos) | Prefijos 8B, 16B, 32B | **`resilient` (8B/16B/32B): 64/64 exacto** (128 bits + 100% tail). **`throughput` (16B/32B): 64/64 exacto**. Con 8B en `throughput`, solo cabe 1 chunk completo de 7B (N/A para 2 chunks consecutivos; requiere 14B para 2 chunks, o 1 chunk completo en posición \(n+1\)). |
| **Part B2** — Ataque ciego completo en anillos escalados | `w=24, ROT=6` (`2^12`); `w=32, ROT=8` (`2^16`), 64 sesiones/modo | **`64/64` recuperación única exacta** en ambos modos para `24-bit` (`1.3 s`) y `32-bit` (`22.2 s`) |
| **Part B3 — ATAQUE CIEGO 64-BIT REAL (`resilient`)** | `BarnSession` real con X25519+HMAC, 0 bits de estado previos, prefijo conocido `b"HDR"` (usa \(p_2, p_3\)), 8 workers NumPy | **`8,388,608,000` evals (`48.83%` de \(2^{34}\)) en `200.17 s` (3m 20s)** (`4.19e7 evals/s`; barrido completo \(2^{34}\) \(\approx 409.9\text{ s}\)). Recuperó `0x95e2490fa74ef49f` exacto y descifró 100% `:SECRET_TELEMETRY_TOKEN=9876543210!` |
| **Part B3 — ATAQUE CIEGO 64-BIT REAL (`throughput`)** | `BarnSession` real con X25519+HMAC, 0 bits previos, prefijo 21B (`p2, p3`), 8 workers NumPy | **`7,516,192,768` evals (`43.75%` de \(2^{34}\)) en `184.37 s` (3m 04s)** (`4.08e7 evals/s`; barrido completo \(2^{34}\) \(\approx 421.4\text{ s}\)). Recuperó `0xfa1154a924cce5fb` exacto y descifró 100% `SECRET_PAYLOAD_CONFIDENTIAL_DATA_BLOCK_99` |
| **Part C** — Predicción directa de bits sin recovery | 64 sesiones × 256 pasos (16,320 transiciones) | Predictores simples (LSB, bit 17, paridad): max advantage `0.0051` (~azar). La predicción real ocurre vía B3 (100% una vez recuperado). |

**Memoria y escalamiento (Part B3):** proceso maestro usó `673 KB` (`resilient`) / `52 KB` (`throughput`) en `tracemalloc`; cada uno de los 8 workers NumPy asignó ~`2.3 MB` de buffers (`5 * 2^15 * 8 B` + tabla `Ku1` `2^17 * 8 B`, ~`18.4 MB` agregados). En C/AVX2 (~`10^9` evals/s) o GPU (~`10^{10}` evals/s), el espacio \(2^{34}\) toma **~17 s en CPU o ~1.7 s en GPU**.

### 1.4 Conclusión y límites de E1

- **DEMOSTRADO + EXPERIMENTAL:** El núcleo Hénon+SINTON de BARN v1.1 está **criptográficamente roto en la práctica** ante KPA (y CPA) en **ambos modos** (`resilient` y `throughput`), con complejidad \(O(2^{34})\) ejecutada y verificada de punta a punta en **~3 minutos** sobre un portátil convencional sin compilador C.
- **Límite / nota:** En `throughput`, 8 bytes conocidos no cubren 2 chunks completos de 7B si empiezan en índice 0 (requiere al menos 1 chunk completo en posición \(n+1\), p.ej. bytes 7..13, más 1 byte/chunk adicional o filtro de 8 bits para confirmar, es decir ~14B si es prefijo alineado al inicio, aunque un solo chunk conocido de 7B en \(p_{n+1}\) + \(S_{n+1}, S_{n+2}, S_{n+3}\) ya genera el estado candidato). En `resilient`, basta con **2 bytes conocidos** (\(p_2, p_3\)), y **HIPÓTESIS:** un ataque ciphertext-only (\(p_2 \in [0..255]\) desconocido) cuesta \(2^{42}\) evaluaciones (aún factible en GPU), pendiente de PoC.

---

## 2. E2 — Chosen-Plaintext Distinguishers

**Script:** `research/phase4/e2_distinguishers.py` | **Resultados:** `research/phase4/results/e2_results.json`.

### 2.1 Metodología y controles

Se ejecutaron **75 pruebas estadísticas** con control uniforme independiente (16,384 sintones = 131,072 bytes por serie), corrección múltiple **Holm-Bonferroni** (\(\alpha = 0.05\)), intervalos de confianza **Wilson 95%** y tamaño de efecto (*empirical distinguishing advantage*).

### 2.2 Resultados medidos (**EXPERIMENTAL**)

1. **Pruebas estadísticas de traza única y cross-sesión (66 pruebas):**
   - Plaintext constante (`0x00`, `0x01`, `0xFF`, `0xAA`), secuencial, potencias de 2, patrón `"ATAQUE_DE_PRUEBA_"`, y correlaciones entre sesiones X25519 independientes (256 sesiones/modo):
   - Entropía de Shannon medida: `7.9984 - 7.9988 bits/byte` (control: `7.9984`).
   - Peso de Hamming de \(S_n \oplus S_{n+1}\): `31.92 - 32.03` (esperado 32.0).
   - **0 / 66** pruebas de traza única o cross-sesión fueron significativas tras Holm-Bonferroni (una prueba aislada `fresh_x25519_throughput_lsb` dio `p_raw = 0.0048`, que corrige a `p_adj = 0.32 > 0.05`).
2. **Diferencial por flip de 1 bit en misma semilla (`same_seed_primitive`, 2,000 ensayos × 7 bits):**
   - **7 / 7 pruebas significativas (`p_raw = 0.0`, `p_Holm = 0.0`)**:
   - Modificar un bit \(k \in \{0, 1, 4, 7, 17, 31, 55\}\) del plaintext en la misma semilla produce **cancelación exacta de \(M(y_{n+1})\)** en \(S_{n+1}' \oplus S_{n+1} = (x_{n+1} + 2^k) \oplus x_{n+1}\):
     - `bit_0`: acierto `2000/2000 (100%)`, esperado uniforme `0.50`, **advantage = `0.500`** (CI95 `[0.9981, 1.0]`).
     - `bit_7`: acierto `2000/2000 (100%)`, esperado `2^{-8}`, **advantage = `0.9961`**.
     - `bit_17`: acierto `2000/2000 (100%)`, esperado `2^{-18}`, **advantage = `0.999996`**.
     - `bit_55`: acierto `2000/2000 (100%)`, esperado `2^{-56}`, **advantage = `1.0000`**, y en el paso 2 el LSB de \(S_2' \oplus S_2\) permanece idéntico en **`100%` (`step2_lsb_zero_rate = 1.0`)**.
3. **Diferencial con X25519 fresco por sesión (`fresh_x25519_session`):**
   - El handshake efímero genera \((x_0, y_0)\) independientes y bloquea este diferencial entre sesiones distintas (no dentro de una misma sesión si hubiera reseteo/reuso de semillas).

### 2.3 Interpretación y límites de E2

**DEMOSTRADO + EXPERIMENTAL:** La alta entropía y ausencia de correlaciones lineales simples en una traza aislada **no** impiden que E1 recupere el estado en ~3 minutos. Asimismo, la primitiva `step_henon` no es un AEAD/PRP seguro bajo reuso de estado (advantage `1.0` con 1 bit flipped).

---

## 3. E3 — Adversarial Heal / Plaintext Injection (T-13) y Forgery (T-03)

**Script:** `research/phase4/e3_heal_adversarial.py` | **Resultados:** `research/phase4/results/e3_results.json`.

### 3.1 Escenarios y resultados (**EXPERIMENTAL** sobre `BarnSession` real)

| Escenario | Capacidad del atacante | Medición | Resultado observado |
|---|---|---|---|
| **A1** — `resilient` drop `seq=2`, `S'` aleatorio @ `seq=3` | Sin estado ni KP | 50,000 ensayos (64 sesiones X25519) | **`0 / 50,000` aceptados** (`CI95 [0, 7.68e-5]`); `50,000` `rx.active = False`. |
| **A2** — `throughput` in-order, `S'` aleatorio @ `seq=1` | Sin estado ni KP | 20,000 ensayos (64 sesiones X25519) | **`78 / 20,000` aceptados (`0.390%`)**, CI95 `[0.313%, 0.486%]` — coincide con **`2^{-8} = 0.3906%`** (**DEMOSTRADO** por `delta <= MASK56`). |
| **A3** — Inyección de `EOT` (`SINTON = 0xFFFFFFFFFFFFFFFF`) | **Sin estado, sin KP, sin clave** | 64 sesiones (ambos modos) | **`64 / 64` (100%) aceptado y trunca stream al `payload_len` elegido por el atacante**. |
| **B** — Drop `seq=4`, `S'` forjado con estado \((x_3, y_3)\) | Conoce estado previo (p.ej. vía E1) | 64 sesiones `resilient` | **`64 / 64` (100%) `healed` con los 2 bytes elegidos**; en `32/32` pares desincroniza/mata TX legítimo; en `32/32` impares **secuestra todo el stream posterior**. |
| **C1** — Oráculo de heal con flip de bit alto (`1 << 60`) | Solo `(p, S)` previos | 64 sesiones | **`64 / 64` mata `BarnSession` en la 1.ª consulta** (`active = False`; límite 1 bit/sesión). |
| **C2** — **Hallazgo nuevo: Flip de bits bajos (`0..7`) en `SINTON`** | Solo intercepta cable (sin clave ni estado) | 64 sesiones × bits `0..63` + 256 ensayos último paquete | En `heal` sobre `'R'` (`0x52`): **`100%` aceptación silenciosa en bits `0..6`** (`64/64`), **`51.6%` en bit `7`** (`33/64`, filtrando el bit de acarreo/estado `x_next[7]`), `0%` en bits `8..63`. En el último paquete antes de EOT: **`256/256` (100%) corrupción silenciosa** tanto en `resilient` como en `throughput`! |

### 3.2 Conclusión sobre T-13 y T-03

- **DEMOSTRADO + EXPERIMENTAL:** Un atacante **sin estado** no puede dirigir plaintext arbitrario vía heal aleatorio en `resilient` (~`2^{-48}`), pero **sí** puede truncar 100% de las sesiones con un EOT falso, forjar paquetes en `throughput` con tasa `1/256`, y **corromper silenciosamente** bytes de payload volteando bits `0..7` (`resilient`) o `0..55` (`throughput`) en el último paquete (desmintiendo el claim genérico de detección de bit-flip de `audit_barn.py`).
- **DEMOSTRADO + EXPERIMENTAL:** Con el estado recuperado por E1 (~3 min), la inyección de plaintext elegido vía `heal` (Escenario B) y el secuestro total del flujo tienen éxito del **100%**.

---

## 4. E4 — Validación Empírica del Modelo de Falsos Positivos del Heal

**Script:** `research/phase4/e4_heal_false_positive.py` | **Resultados:** `research/phase4/results/e4_results.json`.

### 4.1 Resultados (**EXPERIMENTAL**)

- **Equivalencia NumPy ↔ `barn.core.heal_single_packet_loss`:** `5,000 / 5,000` coincidencia exacta bit a bit.
- **Muestreo aleatorio (`1,000,000` triples × `256` candidatos = `256,000,000` evaluaciones en `16.40 s`):**

| Umbral de residuo | Prob. uniforme esperada | Hits esperados | Hits observados | Tasa observada [IC 95%] | ¿Consistente? |
|---|---:|---:|---:|---|---|
| `< 2^56` (margen 8 bits) | \(2^{-8} = 3.906\times10^{-3}\) | `1,000,000` | **`999,795`** | `3.9054e-3` `[3.898e-3, 3.913e-3]` | Sí |
| `< 2^48` (margen 16 bits) | \(2^{-16} = 1.526\times10^{-5}\) | `3,906.25` | **`3,819`** | `1.4918e-5` `[1.445e-5, 1.540e-5]` | Sí |
| `< 2^40` (margen 24 bits) | \(2^{-24} = 5.960\times10^{-8}\) | `15.26` | **`16`** | `6.250e-8` `[3.847e-8, 1.015e-7]` | Sí |
| `< 2^32` (32 bits) | \(2^{-32} = 2.328\times10^{-10}\) | `0.0596` | **`0`** | `<= 1.170e-8` (CP 95%) | Sí |
| `<= 255` (56 bits — heal real) | \(2^{-56} = 1.388\times10^{-17}\) | `3.55e-9` | **`0`** | `<= 1.170e-8` (`~2^{-26.35}`) | No refutable aquí |

- **Casos estructurales (`50,000` ensayos c/u):**
  - Pérdida legítima única (`legit_1drop_exact_heal`): **`50,000 / 50,000`** (`0` colisiones rechazadas).
  - Doble pérdida presentada como `seq=n+1`: `0 / 50,000` aceptados.
  - Flip aleatorio de 1 bit sobre `S_{n+1}` legítimo: **`5,399 / 50,000` (`10.80%`) aceptados con byte corrupto** (confirmando el hallazgo de bits bajos `0..7`: `~8/64 * 86%`).

### 4.2 Qué puede y qué NO puede concluirse

- **EXPERIMENTAL:** La distribución del residuo modular frente a entradas aleatorias es estadísticamente consistente con uniformidad hasta filtros de 24 bits (`16` vs `15.26`).
- **Límite honesto:** Con \(2.56 \times 10^8\) evaluaciones **no es posible confirmar empíricamente \(2^{-56}\)**; observar `0` aciertos solo acota \(p \le 2^{-26.35}\) (95% Clopper-Pearson). Y la cota de aceptación falsa del procedimiento completo de 256 candidatos bajo modelo uniforme sigue siendo \(1 - (1 - 2^{-56})^{256} \approx 255 \cdot 2^{-56} \approx 2^{-48}\) (**DEMOSTRADO** por unión/inclusión, no \(2^{-56}\)), siempre bajo **ausencia de bit-flips intencionales** en bits bajos.

---

## 5. E5 — Análisis de Periodicidad y Estructura en \(\mathbb{Z}/2^{64}\mathbb{Z}\)

**Script:** `research/phase4/e5_periodicity_structure.py` | **Resultados:** `research/phase4/results/e5_results.json`.

### 5.1 Resultados algebraicos y empíricos

1. **DEMOSTRADO (`check_mod2_and_fixed_points_64bit`):**
   - Porque \(B = 300007\) es impar, el mapa 2D \((x,y) \mapsto (1 - Ax^2 + y + p, B x) \bmod 2^{64}\) es una **biyección exacta (permutación)** en \((\mathbb{Z}/2^{64}\mathbb{Z})^2\) para todo \(p\) fijo: no existen colas transitorias ni atractor convergente; todo estado pertenece a un ciclo puro.
   - Módulo 2 (con \(p\) par), `(1, 1) -> (1, 1)` es punto fijo mod 2, y `(0,0) -> (1,0) -> (0,1) -> (0,0)` es un 3-ciclo.
   - Levantamiento Hensel mod \(2 \to 2^{64}\) muestra **0 puntos fijos exactos** en \(\mathbb{Z}/2^{64}\mathbb{Z}\) para \(p=0\).
2. **EXPERIMENTAL — Colapso de período en anillos \(\mathbb{Z}/2^k\mathbb{Z}\):**
   - Enumeración exhaustiva (`k = 4, 6, 8, 10`) y muestreo (`k = 12, 16`) muestran que aunque el espacio de estados es \(2^{2k}\):
     - Para \(p = 0\): el ciclo máximo observado es exactamente **`3 * 2^{k-2}`** (`12, 48, 192, 768, 3072, 49152` para `k=4,6,8,10,12,16`).
     - Para \(p = 1\): el ciclo máximo es exactamente **`2^k`** (`16, 64, 256, 1024`).
     - Peor aún: existen **ciclos muy cortos** (`min_cycle_len = 12` para `p=0` en `k=4, 8, 10`, y `6` para `p=1` en `k=4, 6, 8, 10`)!
   - **HIPÓTESIS:** En \(\mathbb{Z}/2^{64}\mathbb{Z}\) (\(2^{128}\) estados), esta ley 2-ádica limita el período máximo a \(O(2^{64})\), \(\sqrt{\text{espacio}}\), y potencialmente conserva ciclos cortos si la rama `(1,1) mod 2` no crece con \(k\).
3. **EXPERIMENTAL — Avalancha deficiente (`avalanche_and_orbit_64bit`, 500 semillas):**
   - Flip de 1 bit aleatorio en \(x_0\): la distancia de Hamming media en \(S_t\) queda estancada en **`22.10 – 22.62` bits de 64** desde \(t=1\) hasta \(t=12\) (muy por debajo del ideal de difusión de `32.0` bits, porque el acarreo aritmético mod \(2^{64}\) solo propaga hacia bits superiores y `ROTL17` rota una sola vez).
   - Flip de 1 bit en \(y_0\): en \(t=1\) la distancia media en \(S_1\) es solo **`1.93` bits de 64** (porque \(y_0\) entra linealmente en \(x_1\) y no entra en \(y_1\)).
   - Órbita de 200,000 pasos con \(p=0\): balance de bits entre `0.4968` y `0.5023`, `0` colisiones en los primeros `50,000` pasos.

---

## 6. Resumen comparativo de fuentes y verificación

| Fuente | Afirmación respaldada | Interpretación propia para BARN |
|---|---|---|
| **Hénon (1976)**, *Commun. Math. Phys.* 50:69–77, [DOI:10.1007/BF01608556](https://doi.org/10.1007/BF01608556) | Define el mapa continuo sobre \(\mathbb{R}^2\) con atractor extraño para parámetros clásicos. | No transfiere propiedades topológicas ni ergodicidad a \(\mathbb{Z}/2^{64}\mathbb{Z}\), donde es una permutación con ciclos \(\le O(2^{64})\) y avalancha de ~22/64 bits. |
| **Alvarez & Li (2006)**, *Int. J. Bifurcation and Chaos* 16(8):2129–2151, [DOI:10.1142/S0218127406015970](https://doi.org/10.1142/S0218127406015970) | Reglas básicas de criptografía caótica: avalancha completa, precisión finita y definición precisa de espacio de claves. | BARN viola la Regla 6 (avalancha incompleta 22/64 bits, flips de bits bajos sin difusión hacia abajo) y carece de reducción de seguridad. |
| **Arroyo et al. (2009)**, *arXiv:0812.0765*, [arXiv](https://arxiv.org/abs/0812.0765) | Crítica de criptosistemas digitales caóticos (Hénon/logístico): precisión finita degrada dinámica y expone estructura algebraica. | Confirmado en E1: la estructura 2-ádica + `ROTL17` en \(\mathbb{Z}/2^{64}\mathbb{Z}\) colapsa 128 bits a \(2^{34}\). |
| **Li et al. (2007)**, *arXiv:0710.5455*, [arXiv](https://arxiv.org/abs/0710.5455); **Alvarez et al. (2011)**, [DOI:10.1007/978-3-642-20542-2_8](https://doi.org/10.1007/978-3-642-20542-2_8) | Survey de fallos históricos en cifrados caóticos por recuperación de estado/parámetros. | E1 añade a BARN a la lista de esquemas caóticos rotos por recuperación práctica de estado. |
| **Shannon (1949)**, *Bell Syst. Tech. J.* 28(4) | Entropía máxima necesaria en perfect secrecy bajo clave aleatoria de longitud \(\ge\) mensaje. | No valida seguridad computacional: E2 muestra `7.998 bits/byte` en un sistema que E1 rompe en ~3 minutos. |
| **RFC 7748** (X25519), **RFC 5869** (HKDF), **RFC 8439** (ChaCha20-Poly1305), **RFC 5116**, **NIST SP 800-38D** | Estándares de acuerdo efímero, KDF extract-and-expand y AEAD. | Solo la capa X25519 del handshake usa estándar sólido; el KDF ad hoc y el data plane sin AEAD quedan expuestos. |
