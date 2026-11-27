# barn_config.py
MOD = 2**64
MASK64 = 0xFFFFFFFFFFFFFFFF

# Parámetros no lineales primos en 64 bits
A = 1400003
B = 300007

# Semilla inicial secreta (128 bits de estado combinado)
SEED_X0 = 0x5A8279996ED9EBA1
SEED_Y0 = 0x8F1BBCDCCA62C1D6

# Parámetro de difusión bit a bit
ROT_BITS = 17

# Configuración de red
UDP_PORT = 5005
END_OF_TRANSMISSION = 0xFFFFFFFFFFFFFFFF

def rotl64(val: int, r: int) -> int:
    """Rotación circular a la izquierda en 64 bits."""
    val &= MASK64
    return ((val << r) | (val >> (64 - r))) & MASK64

def project_sinton(x: int, y: int) -> int:
    """Oculta el estado interno x mezclándolo no linealmente con y."""
    mask = rotl64((y * 0x9E3779B97F4A7C15) & MASK64, ROT_BITS)
    return (x ^ mask) & MASK64

def recover_state_x(sinton: int, y: int) -> int:
    """Recupera el estado interno x a partir del sintón público usando el y sincronizado."""
    mask = rotl64((y * 0x9E3779B97F4A7C15) & MASK64, ROT_BITS)
    return (sinton ^ mask) & MASK64