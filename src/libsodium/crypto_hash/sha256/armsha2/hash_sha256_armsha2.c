#include <stddef.h>
#include <stdint.h>

#include "private/common.h"

#if defined(HAVE_ARMCRYPTO) && defined(NATIVE_LITTLE_ENDIAN)

# include "hash_sha256_armsha2.h"

# ifndef __ARM_FEATURE_CRYPTO
#  define __ARM_FEATURE_CRYPTO 1
# endif
# ifndef __ARM_FEATURE_SHA2
#  define __ARM_FEATURE_SHA2 1
# endif

# include <arm_neon.h>

# ifdef __clang__
#  pragma clang attribute push(__attribute__((target("neon,crypto,sha2"))), apply_to = function)
# elif defined(__GNUC__)
#  pragma GCC target("+simd+crypto")
# endif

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

# define ROUNDS4(W, K)                                 \
    do {                                              \
        WK     = vaddq_u32((W), vld1q_u32(&Krnd[K])); \
        ABCD   = STATE0;                              \
        STATE0 = vsha256hq_u32(STATE0, STATE1, WK);   \
        STATE1 = vsha256h2q_u32(STATE1, ABCD, WK);    \
    } while (0)

void
sha256_transform_armsha2(uint32_t state[8], const unsigned char *in, size_t blocks)
{
    uint32x4_t STATE0, STATE1;
    uint32x4_t ABCD_SAVE, EFGH_SAVE;
    uint32x4_t MSG0, MSG1, MSG2, MSG3;
    uint32x4_t WK, ABCD;

    STATE0 = vld1q_u32(&state[0]);
    STATE1 = vld1q_u32(&state[4]);

    while (blocks > 0U) {
        ABCD_SAVE = STATE0;
        EFGH_SAVE = STATE1;

        MSG0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&in[0])));
        MSG1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&in[16])));
        MSG2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&in[32])));
        MSG3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&in[48])));

        ROUNDS4(MSG0, 0);
        MSG0 = vsha256su0q_u32(MSG0, MSG1);
        ROUNDS4(MSG1, 4);
        MSG0 = vsha256su1q_u32(MSG0, MSG2, MSG3);
        MSG1 = vsha256su0q_u32(MSG1, MSG2);
        ROUNDS4(MSG2, 8);
        MSG1 = vsha256su1q_u32(MSG1, MSG3, MSG0);
        MSG2 = vsha256su0q_u32(MSG2, MSG3);
        ROUNDS4(MSG3, 12);
        MSG2 = vsha256su1q_u32(MSG2, MSG0, MSG1);
        MSG3 = vsha256su0q_u32(MSG3, MSG0);
        ROUNDS4(MSG0, 16);
        MSG3 = vsha256su1q_u32(MSG3, MSG1, MSG2);
        MSG0 = vsha256su0q_u32(MSG0, MSG1);
        ROUNDS4(MSG1, 20);
        MSG0 = vsha256su1q_u32(MSG0, MSG2, MSG3);
        MSG1 = vsha256su0q_u32(MSG1, MSG2);
        ROUNDS4(MSG2, 24);
        MSG1 = vsha256su1q_u32(MSG1, MSG3, MSG0);
        MSG2 = vsha256su0q_u32(MSG2, MSG3);
        ROUNDS4(MSG3, 28);
        MSG2 = vsha256su1q_u32(MSG2, MSG0, MSG1);
        MSG3 = vsha256su0q_u32(MSG3, MSG0);
        ROUNDS4(MSG0, 32);
        MSG3 = vsha256su1q_u32(MSG3, MSG1, MSG2);
        MSG0 = vsha256su0q_u32(MSG0, MSG1);
        ROUNDS4(MSG1, 36);
        MSG0 = vsha256su1q_u32(MSG0, MSG2, MSG3);
        MSG1 = vsha256su0q_u32(MSG1, MSG2);
        ROUNDS4(MSG2, 40);
        MSG1 = vsha256su1q_u32(MSG1, MSG3, MSG0);
        MSG2 = vsha256su0q_u32(MSG2, MSG3);
        ROUNDS4(MSG3, 44);
        MSG2 = vsha256su1q_u32(MSG2, MSG0, MSG1);
        MSG3 = vsha256su0q_u32(MSG3, MSG0);
        ROUNDS4(MSG0, 48);
        MSG3 = vsha256su1q_u32(MSG3, MSG1, MSG2);
        ROUNDS4(MSG1, 52);
        ROUNDS4(MSG2, 56);
        ROUNDS4(MSG3, 60);

        STATE0 = vaddq_u32(STATE0, ABCD_SAVE);
        STATE1 = vaddq_u32(STATE1, EFGH_SAVE);

        in += 64;
        blocks--;
    }

    vst1q_u32(&state[0], STATE0);
    vst1q_u32(&state[4], STATE1);
}

# ifdef __clang__
#  pragma clang attribute pop
# endif

#endif
