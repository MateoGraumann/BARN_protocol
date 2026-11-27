/*
 * barn_core.c — BARN modular Hénon + projection + O(256) heal (C99)
 * Bit-exact with barn/core.py over Z_{2^64} via uint64_t wraparound.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef _WIN32
#  define BARN_API __declspec(dllexport)
#else
#  define BARN_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

static const uint64_t BARN_A = 1400003ULL;
static const uint64_t BARN_B = 300007ULL;
static const uint64_t BARN_PHI64 = 0x9E3779B97F4A7C15ULL;
static const unsigned int BARN_ROT_BITS = 17U;
static const uint64_t BARN_MASK56 = 0x00FFFFFFFFFFFFFFULL;

BARN_API uint64_t barn_rotl64(uint64_t val, unsigned int r)
{
    r &= 63U;
    if (r == 0U) {
        return val;
    }
    return (val << r) | (val >> (64U - r));
}

BARN_API uint64_t barn_project_sinton(uint64_t x, uint64_t y)
{
    uint64_t mask = barn_rotl64(y * BARN_PHI64, BARN_ROT_BITS);
    return x ^ mask;
}

BARN_API uint64_t barn_recover_state_x(uint64_t sinton, uint64_t y)
{
    uint64_t mask = barn_rotl64(y * BARN_PHI64, BARN_ROT_BITS);
    return sinton ^ mask;
}

BARN_API void barn_step_henon(
    uint64_t x,
    uint64_t y,
    uint64_t payload_int,
    uint64_t *out_x,
    uint64_t *out_y,
    uint64_t *out_sinton)
{
    /* x' = (1 - A*x^2 + y + payload) mod 2^64  (uint64 wrap) */
    uint64_t x_next = (uint64_t)1 - BARN_A * x * x + y + payload_int;
    uint64_t y_next = BARN_B * x;
    if (out_x) {
        *out_x = x_next;
    }
    if (out_y) {
        *out_y = y_next;
    }
    if (out_sinton) {
        *out_sinton = barn_project_sinton(x_next, y_next);
    }
}

/*
 * Heal one lost resilient byte using the next sintón.
 * Returns 1 if exactly one candidate in 0..255 fits; 0 on failure/collision.
 *
 * x_prev,y_prev: synchronized state before the lost packet.
 * On success:
 *   out_lost_byte = missing payload
 *   out_x_curr,out_y_curr = state after applying the lost byte
 *   out_x_next,out_y_next = state after the following (received) packet
 */
BARN_API int barn_heal_single_loss(
    uint64_t x_prev,
    uint64_t y_prev,
    uint64_t sinton_next,
    uint8_t *out_lost_byte,
    uint64_t *out_x_curr,
    uint64_t *out_y_curr,
    uint64_t *out_x_next,
    uint64_t *out_y_next)
{
    uint64_t x_n_libre = (uint64_t)1 - BARN_A * x_prev * x_prev + y_prev;
    uint64_t y_n = BARN_B * x_prev;
    int found = 0;
    uint8_t lost = 0;
    uint64_t x_curr = 0, y_curr = 0, x_n = 0, y_n2 = 0;
    unsigned int cand;

    (void)BARN_MASK56; /* exported conceptually; used by Python packing */

    for (cand = 0; cand < 256U; cand++) {
        uint64_t x_n_cand = x_n_libre + (uint64_t)cand;
        uint64_t y_next_cand = BARN_B * x_n_cand;
        uint64_t x_next_libre = (uint64_t)1 - BARN_A * x_n_cand * x_n_cand + y_n;
        uint64_t real_x_next = barn_recover_state_x(sinton_next, y_next_cand);
        uint64_t delta_next = real_x_next - x_next_libre;

        if (delta_next <= 0xFFULL) {
            if (found) {
                return 0; /* collision: more than one valid byte */
            }
            found = 1;
            lost = (uint8_t)cand;
            x_curr = x_n_cand;
            y_curr = y_n;
            x_n = real_x_next;
            y_n2 = y_next_cand;
        }
    }

    if (!found) {
        return 0;
    }
    if (out_lost_byte) {
        *out_lost_byte = lost;
    }
    if (out_x_curr) {
        *out_x_curr = x_curr;
    }
    if (out_y_curr) {
        *out_y_curr = y_curr;
    }
    if (out_x_next) {
        *out_x_next = x_n;
    }
    if (out_y_next) {
        *out_y_next = y_n2;
    }
    return 1;
}

#ifdef __cplusplus
}
#endif
