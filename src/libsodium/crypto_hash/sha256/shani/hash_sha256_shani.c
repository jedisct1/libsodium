#include <stddef.h>
#include <stdint.h>

#include "private/common.h"

#if defined(HAVE_TMMINTRIN_H) && defined(HAVE_SHAINTRIN_H)

# ifdef __clang__
#  pragma clang attribute push(__attribute__((target("sse2,ssse3,sha"))), apply_to = function)
# elif defined(__GNUC__)
#  pragma GCC target("sse2,ssse3,sha")
# endif

# include <immintrin.h>
# include <tmmintrin.h>

# include "hash_sha256_shani.h"

static const uint32_t Krnd[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

# define LOAD128(a)     _mm_loadu_si128((const __m128i *) (const void *) (a))
# define STORE128(a, b) _mm_storeu_si128((__m128i *) (void *) (a), (b))

# define ROUNDS4(W, K)                                             \
    do {                                                          \
        MSG    = _mm_add_epi32((W), LOAD128(&Krnd[K]));           \
        STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);      \
        MSG    = _mm_shuffle_epi32(MSG, 0x0e);                    \
        STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);      \
    } while (0)

/* Finishes the next four message schedule words */
# define SCHEDULE(W_NEXT, W, W_PREV)                                  \
    W_NEXT = _mm_sha256msg2_epu32(                                   \
        _mm_add_epi32((W_NEXT), _mm_alignr_epi8((W), (W_PREV), 4)), (W))

void
sha256_transform_shani(uint32_t state[8], const unsigned char *in, size_t blocks)
{
    const __m128i BSWAP = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    __m128i       STATE0, STATE1;
    __m128i       ABEF_SAVE, CDGH_SAVE;
    __m128i       MSG, MSG0, MSG1, MSG2, MSG3;
    __m128i       TMP;

    /* The SHA instructions expect the state as ABEF and CDGH */
    TMP    = LOAD128(&state[0]);
    STATE1 = LOAD128(&state[4]);
    STATE0 = _mm_shuffle_epi32(_mm_unpacklo_epi64(STATE1, TMP), 0xb1);
    STATE1 = _mm_shuffle_epi32(_mm_unpackhi_epi64(STATE1, TMP), 0xb1);

    while (blocks > 0U) {
        ABEF_SAVE = STATE0;
        CDGH_SAVE = STATE1;

        MSG0 = _mm_shuffle_epi8(LOAD128(&in[0]), BSWAP);
        MSG1 = _mm_shuffle_epi8(LOAD128(&in[16]), BSWAP);
        MSG2 = _mm_shuffle_epi8(LOAD128(&in[32]), BSWAP);
        MSG3 = _mm_shuffle_epi8(LOAD128(&in[48]), BSWAP);

        ROUNDS4(MSG0, 0);
        ROUNDS4(MSG1, 4);
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);
        ROUNDS4(MSG2, 8);
        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);
        ROUNDS4(MSG3, 12);
        SCHEDULE(MSG0, MSG3, MSG2);
        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);
        ROUNDS4(MSG0, 16);
        SCHEDULE(MSG1, MSG0, MSG3);
        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);
        ROUNDS4(MSG1, 20);
        SCHEDULE(MSG2, MSG1, MSG0);
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);
        ROUNDS4(MSG2, 24);
        SCHEDULE(MSG3, MSG2, MSG1);
        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);
        ROUNDS4(MSG3, 28);
        SCHEDULE(MSG0, MSG3, MSG2);
        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);
        ROUNDS4(MSG0, 32);
        SCHEDULE(MSG1, MSG0, MSG3);
        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);
        ROUNDS4(MSG1, 36);
        SCHEDULE(MSG2, MSG1, MSG0);
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);
        ROUNDS4(MSG2, 40);
        SCHEDULE(MSG3, MSG2, MSG1);
        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);
        ROUNDS4(MSG3, 44);
        SCHEDULE(MSG0, MSG3, MSG2);
        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);
        ROUNDS4(MSG0, 48);
        SCHEDULE(MSG1, MSG0, MSG3);
        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);
        ROUNDS4(MSG1, 52);
        SCHEDULE(MSG2, MSG1, MSG0);
        ROUNDS4(MSG2, 56);
        SCHEDULE(MSG3, MSG2, MSG1);
        ROUNDS4(MSG3, 60);

        STATE0 = _mm_add_epi32(STATE0, ABEF_SAVE);
        STATE1 = _mm_add_epi32(STATE1, CDGH_SAVE);

        in += 64;
        blocks--;
    }

    STATE0 = _mm_shuffle_epi32(STATE0, 0xb1);
    STATE1 = _mm_shuffle_epi32(STATE1, 0xb1);
    STORE128(&state[0], _mm_unpackhi_epi64(STATE0, STATE1));
    STORE128(&state[4], _mm_unpacklo_epi64(STATE0, STATE1));
}

# ifdef __clang__
#  pragma clang attribute pop
# endif

#endif
