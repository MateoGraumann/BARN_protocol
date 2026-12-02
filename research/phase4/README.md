# BARN Phase 4 — Isolated Experimental Research Harness

Este directorio contiene exclusivamente los scripts, resultados y reportes de la **Fase 4** sobre **BARN v1.1** (`de04d92` + drift local observado en el baseline de Fase 1/4).

**Garantía de aislamiento:** ningún archivo productivo de BARN v1.1 (`barn/`, `tests/`, `examples/`, `SPEC_BARN_v1_1.md`, `README.md`, `pyproject.toml`) fue modificado durante la Fase 4. La limpieza posterior al cierre (sin credenciales en demos y `transport.py`, nuevo README, especificación movida a `docs/`) no altera la lógica evaluada en los experimentos.

## Entorno y dependencias utilizadas

- OS / CPU: `Windows 10/11 (AMD64 Family 23 Model 24 Stepping 1, 8 logical cores)`
- Python: `3.10.4` (CPython, Windows)
- Librerías medidas:
  - `numpy == 1.22.3`
  - `scipy == 1.8.0`
  - `cryptography == 43.0.1`
  - `PyNaCl == 1.5.0` (disponible en entorno)
  - `pycryptodome == 3.23.0` (disponible en entorno)
- Compilador C (`gcc` / `clang` / `cl`): **no disponible** en este host (`NATIVE_ACCEL_ENABLED=False`).
- Hardware MCU / MicroPython: sin placa durante E1–E5 y el benchmark de transporte. Después se midió una **Raspberry Pi Pico W** (RP2040 a 125 MHz, MicroPython 1.28.0) con los scripts de `mcu/`.

## Reproducción de experimentos

Ejecutar desde la raíz del repositorio (`barn_poc/`):

```powershell
# E1: Known-Plaintext State Recovery (T-02)
# Incluye verificación 64 sesiones, escalado 24/32-bit, y ataque ciego 64-bit completo (2^34)
python -m research.phase4.e1_state_recovery --full-64bit

# E2: Chosen-Plaintext Distinguishers (75 pruebas estadísticas + Holm-Bonferroni)
python -m research.phase4.e2_distinguishers

# E3: Adversarial Heal / Plaintext Injection (T-13) + Forgery / Bit-flip silencioso
python -m research.phase4.e3_heal_adversarial

# E4: False Positive Heal (256,000,000 evaluaciones + validación marginal 8/16/24 bits)
python -m research.phase4.e4_heal_false_positive

# E5: Periodicity and Structural Analysis (Z/2^k Z exhaustivo y órbitas Z/2^64 Z)
python -m research.phase4.e5_periodicity_structure

# Fase 4B: Transport Benchmark (Emulación 9 escenarios + UDP loopback real + microbenchmarks)
python -m research.phase4.transport_benchmark
```

Todos los resultados se exportan en JSON en `research/phase4/results/`.

### Mediciones en la Pico W (requiere placa y `mpremote`)

```powershell
# Primitivas (X25519, ChaCha20-Poly1305, Poly1305, Hénon, AES) -> results/mcu_pico_w.json
python -m research.phase4.mcu.run_on_device COM3
```

El handshake DTLS no se pudo medir; los intentos están descritos en `PHASE4_TRANSPORT_BENCHMARK.md` §4.2 (los scripts de esos intentos se eliminaron al no producir resultados).

## Entregables

- [`PHASE4_EXECUTIVE_REPORT.md`](PHASE4_EXECUTIVE_REPORT.md)
- [`PHASE4_MATHEMATICAL_VALIDATION.md`](PHASE4_MATHEMATICAL_VALIDATION.md)
- [`PHASE4_TRANSPORT_BENCHMARK.md`](PHASE4_TRANSPORT_BENCHMARK.md)
