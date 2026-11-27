# audit_barn.py
import math
from collections import Counter
from barn_config import MOD, A, B, SEED_X0, SEED_Y0, project_sinton

def generar_traza_observada(mensaje: str):
    """Simula lo que ve un observador externo en el canal UDP."""
    x = SEED_X0 % MOD
    y = SEED_Y0 % MOD
    traza_cruda = []      # Versión vulnerable (sin proyección)
    traza_blindada = []   # Versión actual (con proyección no lineal)

    for byte_val in mensaje.encode("utf-8"):
        x_next = (1 - A * (x * x) + y + byte_val) % MOD
        y_next = (B * x) % MOD
        x, y = x_next, y_next

        traza_cruda.append(x)
        traza_blindada.append(project_sinton(x, y))

    return traza_cruda, traza_blindada

def intentar_despeje_algebraico(sintones: list[int]) -> bytearray:
    """
    Intenta recuperar los bytes asumiendo que el sintón revela el estado x.
    Fórmula: byte_n = (x_{n+1} - 1 + A * x_n^2 - B * x_{n-1}) mod 2^64
    """
    recuperado = bytearray()
    for i in range(1, len(sintones) - 1):
        x_prev = sintones[i - 1]
        x_curr = sintones[i]
        x_next = sintones[i + 1]

        candidato = (x_next - 1 + A * (x_curr * x_curr) - B * x_prev) % MOD
        if 0 <= candidato <= 255:
            recuperado.append(candidato)
        else:
            recuperado.append(ord("?"))  # Despeje fallido (fuera de rango byte)
    return recuperado

def medir_entropia_bytes(sintones: list[int]) -> float:
    """Calcula la entropía de Shannon (0.0 a 8.0 bits/byte) de la carga útil."""
    raw_bytes = b"".join(s.to_bytes(8, "big") for s in sintones)
    total = len(raw_bytes)
    conteo = Counter(raw_bytes)
    entropia = -sum((c / total) * math.log2(c / total) for c in conteo.values())
    return entropia

if __name__ == "__main__":
    # Usamos un mensaje repetitivo para probar si se filtran patrones
    mensaje_prueba = "ATAQUE_DE_PRUEBA_" * 20
    cruda, blindada = generar_traza_observada(mensaje_prueba)

    print("=== 1. PRUEBA DE DESPEJE ALGEBRAICO (3 PAQUETES CONSECUTIVOS) ===")
    res_crudo = intentar_despeje_algebraico(cruda)
    res_blindado = intentar_despeje_algebraico(blindada)

    print(f"Sin blindaje (muestra): {res_crudo[:40].decode('ascii', errors='replace')}")
    print(f"Con blindaje (muestra): {res_blindado[:40].decode('ascii', errors='replace')}")

    print("\n=== 2. ANÁLISIS DE ENTROPÍA DE SHANNON (MÁXIMO TEÓRICO = 8.0) ===")
    entropia = medir_entropia_bytes(blindada)
    print(f"Entropía observada en sintones blindados: {entropia:.4f} bits/byte")