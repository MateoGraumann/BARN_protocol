"""Fase 4 -- copia bench_mcu.py a /bench/ en la placa, lo ejecuta y guarda el JSON medido.

Uso:  python -m research.phase4.mcu.run_on_device [PUERTO]     (por defecto COM3)

Escribe solo en /bench/ de la placa. No toca /barn, main.py ni secrets.py.
Los resultados quedan en research/phase4/results/mcu_pico_w.json.
"""
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
RESULTS = HERE.parent / "results" / "mcu_pico_w.json"


def mp(port, *args, check=True, timeout=900):
    return subprocess.run(
        ["mpremote", "connect", port, *args],
        capture_output=True, text=True, check=check, timeout=timeout,
    )


def main():
    port = sys.argv[1] if len(sys.argv) > 1 else "COM3"

    mp(port, "fs", "mkdir", ":bench", check=False)
    mp(port, "fs", "cp", str(HERE / "bench_mcu.py"), ":bench/bench_mcu.py")

    run = mp(port, "exec", "exec(open('/bench/bench_mcu.py').read())")
    out = run.stdout + run.stderr
    print(out)

    m = re.search(r"BENCH_JSON_BEGIN\s*(.*?)\s*BENCH_JSON_END", out, re.S)
    if not m:
        raise SystemExit("No se encontro el bloque JSON; revisar la salida anterior.")

    data = json.loads(m.group(1))
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"\nGuardado: {RESULTS}")


if __name__ == "__main__":
    main()
