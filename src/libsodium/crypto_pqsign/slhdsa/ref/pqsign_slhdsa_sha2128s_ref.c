#include <stdint.h>
#include <string.h>

#include "crypto_auth_hmacsha256.h"
#include "crypto_hash_sha256.h"
#include "crypto_pqsign_slhdsa_sha2128s.h"
#include "crypto_verify_16.h"
#include "pqsign_slhdsa_sha2128s_ref.h"
#include "private/common.h"
#include "private/sha256_transform.h"
#include "randombytes.h"
#include "utils.h"

#define SLHDSA_N              16U
#define SLHDSA_D              7U
#define SLHDSA_XMSS_HEIGHT    9U
#define SLHDSA_XMSS_LEAF_MASK ((1U << SLHDSA_XMSS_HEIGHT) - 1U)
#define SLHDSA_TREE_MASK      (((uint64_t) 1U << ((SLHDSA_D - 1U) * SLHDSA_XMSS_HEIGHT)) - 1U)
#define SLHDSA_FORS_TREES     14U
#define SLHDSA_FORS_HEIGHT    12U
#define SLHDSA_WOTS_CHAINS    35U
#define SLHDSA_WOTS_MAX_DIGIT 15U
#define SLHDSA_ADRS_BYTES     22U
#define SLHDSA_FORS_SIGBYTES  ((1U + SLHDSA_FORS_HEIGHT) * SLHDSA_N)
#define SLHDSA_XMSS_SIGBYTES  ((SLHDSA_WOTS_CHAINS + SLHDSA_XMSS_HEIGHT) * SLHDSA_N)

#define SLHDSA_ADRS_WOTS_HASH  0U
#define SLHDSA_ADRS_WOTS_PK    1U
#define SLHDSA_ADRS_TREE       2U
#define SLHDSA_ADRS_FORS_TREE  3U
#define SLHDSA_ADRS_FORS_ROOTS 4U
#define SLHDSA_ADRS_WOTS_PRF   5U
#define SLHDSA_ADRS_FORS_PRF   6U

#ifndef SLHDSA_PASSES
# define SLHDSA_PASSES 1U
#endif

#if defined(_MSC_VER)
# define SLHDSA_NOINLINE __declspec(noinline)
#elif defined(__clang__) || defined(__GNUC__)
# define SLHDSA_NOINLINE __attribute__((noinline))
#else
# define SLHDSA_NOINLINE
#endif

static volatile uint32_t optblocker_u32;

typedef struct slhdsa_ctx {
    crypto_hash_sha256_state seeded;
    crypto_hash_sha256_state st;
} slhdsa_ctx;

static void
slhdsa_ctx_init(slhdsa_ctx *hctx, const uint8_t pk_seed[SLHDSA_N])
{
    uint8_t block[64];

    memset(block, 0, sizeof block);
    memcpy(block, pk_seed, SLHDSA_N);
    crypto_hash_sha256_init(&hctx->seeded);
    crypto_hash_sha256_update(&hctx->seeded, block, sizeof block);
}

static inline void
slhdsa_thash_init(crypto_hash_sha256_state *st, const slhdsa_ctx *hctx,
                  const uint8_t adrs[SLHDSA_ADRS_BYTES])
{
    *st = hctx->seeded;
    crypto_hash_sha256_update(st, adrs, SLHDSA_ADRS_BYTES);
}

static inline void
slhdsa_thash_final(uint8_t out[SLHDSA_N], crypto_hash_sha256_state *st)
{
    uint8_t digest[crypto_hash_sha256_BYTES];

    crypto_hash_sha256_final(st, digest);
    memcpy(out, digest, SLHDSA_N);
}

static inline void
slhdsa_thash(uint8_t out[SLHDSA_N], slhdsa_ctx *hctx, const uint8_t adrs[SLHDSA_ADRS_BYTES],
             const uint8_t *in, size_t inlen)
{
    crypto_hash_sha256_state *st  = &hctx->st;
    size_t                    len = SLHDSA_ADRS_BYTES + inlen;
    unsigned int              i;

    if (inlen > 2U * SLHDSA_N) {
        slhdsa_thash_init(st, hctx, adrs);
        crypto_hash_sha256_update(st, in, inlen);
        slhdsa_thash_final(out, st);
        return;
    }

    COMPILER_ASSERT(SLHDSA_ADRS_BYTES + 2U * SLHDSA_N <= 55U);
    memcpy(st->state, hctx->seeded.state, sizeof st->state);
    memcpy(st->buf, adrs, SLHDSA_ADRS_BYTES);
    memcpy(st->buf + SLHDSA_ADRS_BYTES, in, inlen);
    st->buf[len] = 0x80U;
    memset(st->buf + len + 1U, 0, 55U - len);
    STORE64_BE(st->buf + 56U, (uint64_t) (64U + len) << 3);
    _crypto_hash_sha256_transform(st->state, st->buf, 1U);
    for (i = 0U; i < SLHDSA_N / 4U; i++) {
        STORE32_BE(out + i * 4U, st->state[i]);
    }
}

static inline void
slhdsa_adrs_set_layer_tree(uint8_t adrs[SLHDSA_ADRS_BYTES], uint8_t layer, uint64_t tree)
{
    adrs[0] = layer;
    STORE64_BE(adrs + 1U, tree);
    memset(adrs + 9U, 0, SLHDSA_ADRS_BYTES - 9U);
}

static inline void
slhdsa_adrs_init(uint8_t adrs[SLHDSA_ADRS_BYTES], const uint8_t base[SLHDSA_ADRS_BYTES],
                 uint8_t type, uint32_t key_pair)
{
    memcpy(adrs, base, SLHDSA_ADRS_BYTES);
    adrs[9] = type;
    STORE32_BE(adrs + 10U, key_pair);
    memset(adrs + 14U, 0, SLHDSA_ADRS_BYTES - 14U);
}

static inline void
slhdsa_adrs_set_words(uint8_t adrs[SLHDSA_ADRS_BYTES], uint32_t word1, uint32_t word2)
{
    STORE32_BE(adrs + 14U, word1);
    STORE32_BE(adrs + 18U, word2);
}

static void
slhdsa_select_keys(uint32_t fors_leaves[SLHDSA_FORS_TREES], uint64_t *tree, uint32_t *key_pair,
                   const uint8_t r[SLHDSA_N],
                   const uint8_t pk[crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES],
                   const uint8_t *ctx, size_t ctxlen, const uint8_t *m,
                   unsigned long long mlen)
{
    static const uint8_t     ctr_zero[4] = { 0U, 0U, 0U, 0U };
    crypto_hash_sha256_state st;
    uint8_t                  digest[crypto_hash_sha256_BYTES];
    uint8_t                  hdr[2];
    const uint8_t           *d = digest;
    uint32_t                 i;

    hdr[0] = 0U;
    hdr[1] = (uint8_t) ctxlen;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, r, SLHDSA_N);
    crypto_hash_sha256_update(&st, pk, crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES);
    crypto_hash_sha256_update(&st, hdr, sizeof hdr);
    crypto_hash_sha256_update(&st, ctx, ctxlen);
    crypto_hash_sha256_update(&st, m, mlen);
    crypto_hash_sha256_final(&st, digest);

    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, r, SLHDSA_N);
    crypto_hash_sha256_update(&st, pk, SLHDSA_N);
    crypto_hash_sha256_update(&st, digest, sizeof digest);
    crypto_hash_sha256_update(&st, ctr_zero, sizeof ctr_zero);
    crypto_hash_sha256_final(&st, digest);

    for (i = 0U; i < SLHDSA_FORS_TREES; i += 2U) {
        fors_leaves[i]      = (i << SLHDSA_FORS_HEIGHT) | ((uint32_t) d[0] << 4) | (d[1] >> 4);
        fors_leaves[i + 1U] = ((i + 1U) << SLHDSA_FORS_HEIGHT) | ((d[1] & 0x0fU) << 8) | d[2];
        d += 3;
    }

    *tree     = LOAD64_BE(digest + 20U) & SLHDSA_TREE_MASK;
    *key_pair = (((uint32_t) digest[28] << 8) | (uint32_t) digest[29]) & SLHDSA_XMSS_LEAF_MASK;
}

static void
slhdsa_wots_digits(uint32_t digits[SLHDSA_WOTS_CHAINS], const uint8_t msg[SLHDSA_N])
{
    uint32_t     csum = 0U;
    unsigned int i;

    for (i = 0U; i < SLHDSA_N; i++) {
        digits[2U * i]      = (uint32_t) (msg[i] >> 4);
        digits[2U * i + 1U] = (uint32_t) (msg[i] & 0x0fU);
        csum += SLHDSA_WOTS_MAX_DIGIT - digits[2U * i];
        csum += SLHDSA_WOTS_MAX_DIGIT - digits[2U * i + 1U];
    }
    digits[32] = (csum >> 8) & 0x0fU;
    digits[33] = (csum >> 4) & 0x0fU;
    digits[34] = csum & 0x0fU;
}

static void
slhdsa_prf(uint8_t secret[SLHDSA_N], slhdsa_ctx *hctx, const uint8_t sk_seed[SLHDSA_N],
           const uint8_t base_adrs[SLHDSA_ADRS_BYTES], uint8_t type, uint32_t key_pair,
           uint32_t word1, uint32_t word2)
{
    uint8_t adrs[SLHDSA_ADRS_BYTES];

    slhdsa_adrs_init(adrs, base_adrs, type, key_pair);
    slhdsa_adrs_set_words(adrs, word1, word2);
    slhdsa_thash(secret, hctx, adrs, sk_seed, SLHDSA_N);
}

static void
slhdsa_wots_pk(uint8_t pk_out[SLHDSA_N], uint8_t nodes[SLHDSA_WOTS_CHAINS * SLHDSA_N],
               slhdsa_ctx *hctx, const uint8_t base_adrs[SLHDSA_ADRS_BYTES], uint32_t key_pair,
               const uint32_t digits[SLHDSA_WOTS_CHAINS])
{
    uint8_t  adrs[SLHDSA_ADRS_BYTES];
    uint32_t i;
    uint32_t step;

    slhdsa_adrs_init(adrs, base_adrs, SLHDSA_ADRS_WOTS_HASH, key_pair);
    for (step = 0U; step < SLHDSA_WOTS_MAX_DIGIT; step++) {
        for (i = 0U; i < SLHDSA_WOTS_CHAINS; i++) {
            if (step >= digits[i]) {
                slhdsa_adrs_set_words(adrs, i, step);
                slhdsa_thash(nodes + i * SLHDSA_N, hctx, adrs, nodes + i * SLHDSA_N, SLHDSA_N);
            }
        }
    }
    slhdsa_adrs_init(adrs, base_adrs, SLHDSA_ADRS_WOTS_PK, key_pair);
    slhdsa_thash(pk_out, hctx, adrs, nodes, SLHDSA_WOTS_CHAINS * SLHDSA_N);
}

typedef struct slhdsa_sig_writer {
    uint8_t *sig;
    size_t   pos;
    uint32_t diff;
    int      compare_only;
    int      err;
} slhdsa_sig_writer;

static void
slhdsa_sig_write(slhdsa_sig_writer *w, const uint8_t *chunk, size_t len)
{
    const volatile uint8_t *s;
    size_t                  i;

    if (w->err != 0 || w->pos > crypto_pqsign_slhdsa_sha2128s_BYTES ||
        len > crypto_pqsign_slhdsa_sha2128s_BYTES - w->pos) {
        w->err = 1;
        return;
    }
    if (w->compare_only == 0) {
        memcpy(w->sig + w->pos, chunk, len);
    } else {
        s = (const volatile uint8_t *) (w->sig + w->pos);
        for (i = 0U; i < len; i++) {
            w->diff |= (uint32_t) (s[i] ^ chunk[i]);
        }
    }
    w->pos += len;
}

static void
slhdsa_treehash(uint8_t root[SLHDSA_N], slhdsa_sig_writer *writer, slhdsa_ctx *hctx,
                const uint8_t sk_seed[SLHDSA_N], const uint8_t base_adrs[SLHDSA_ADRS_BYTES],
                uint32_t key_pair, uint32_t signed_leaf, int is_fors)
{
    static const uint32_t no_digits[SLHDSA_WOTS_CHAINS] = { 0U };
    uint8_t               stack[(SLHDSA_FORS_HEIGHT + 1U) * SLHDSA_N];
    uint8_t               path[SLHDSA_FORS_HEIGHT * SLHDSA_N];
    uint8_t               wots_nodes[SLHDSA_WOTS_CHAINS * SLHDSA_N];
    uint8_t               tree_adrs[SLHDSA_ADRS_BYTES];
    uint8_t              *node       = stack;
    unsigned int          height     = (is_fors != 0) ? SLHDSA_FORS_HEIGHT : SLHDSA_XMSS_HEIGHT;
    uint32_t              first_leaf = (signed_leaf >> height) << height;
    uint32_t              i;
    uint32_t              j;
    uint32_t              idx;
    unsigned int          z;

    if (is_fors != 0) {
        slhdsa_adrs_init(tree_adrs, base_adrs, SLHDSA_ADRS_FORS_TREE, key_pair);
    } else {
        slhdsa_adrs_init(tree_adrs, base_adrs, SLHDSA_ADRS_TREE, 0U);
    }

    for (i = 0U; i < ((uint32_t) 1U << height); i++) {
        idx = first_leaf + i;
        if (is_fors != 0) {
            slhdsa_prf(node, hctx, sk_seed, base_adrs, SLHDSA_ADRS_FORS_PRF, key_pair, 0U, idx);
            slhdsa_adrs_set_words(tree_adrs, 0U, idx);
            slhdsa_thash(node, hctx, tree_adrs, node, SLHDSA_N);
        } else {
            for (j = 0U; j < SLHDSA_WOTS_CHAINS; j++) {
                slhdsa_prf(wots_nodes + j * SLHDSA_N, hctx, sk_seed, base_adrs,
                           SLHDSA_ADRS_WOTS_PRF, idx, j, 0U);
            }
            slhdsa_wots_pk(node, wots_nodes, hctx, base_adrs, idx, no_digits);
        }
        for (z = 0U;; z++) {
            if (z < height && idx == ((signed_leaf >> z) ^ 1U)) {
                memcpy(path + (size_t) z * SLHDSA_N, node, SLHDSA_N);
            }
            if (((i >> z) & 1U) == 0U) {
                break;
            }
            idx >>= 1;
            node -= SLHDSA_N;
            slhdsa_adrs_set_words(tree_adrs, z + 1U, idx);
            slhdsa_thash(node, hctx, tree_adrs, node, 2U * SLHDSA_N);
        }
        node += SLHDSA_N;
    }

    memcpy(root, stack, SLHDSA_N);
    if (writer != NULL) {
        slhdsa_sig_write(writer, path, (size_t) height * SLHDSA_N);
    }
}

static void
slhdsa_root_from_path(uint8_t node[SLHDSA_N], slhdsa_ctx *hctx,
                      uint8_t tree_adrs[SLHDSA_ADRS_BYTES], uint32_t idx, const uint8_t *path,
                      unsigned int height)
{
    uint8_t      children[2U * SLHDSA_N];
    unsigned int z;

    for (z = 0U; z < height; z++) {
        if ((idx & 1U) == 0U) {
            memcpy(children, node, SLHDSA_N);
            memcpy(children + SLHDSA_N, path + (size_t) z * SLHDSA_N, SLHDSA_N);
        } else {
            memcpy(children, path + (size_t) z * SLHDSA_N, SLHDSA_N);
            memcpy(children + SLHDSA_N, node, SLHDSA_N);
        }
        idx >>= 1;
        slhdsa_adrs_set_words(tree_adrs, z + 1U, idx);
        slhdsa_thash(node, hctx, tree_adrs, children, sizeof children);
    }
}

static SLHDSA_NOINLINE int
slhdsa_sign_pass(slhdsa_sig_writer *writer, const uint8_t *ctx, size_t ctxlen, const uint8_t *m,
                 unsigned long long mlen,
                 const uint8_t      sk[crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES],
                 const uint8_t      opt_rand[SLHDSA_N])
{
    slhdsa_ctx                   hctx;
    crypto_auth_hmacsha256_state prf_st;
    crypto_hash_sha256_state     roots_st;
    uint8_t                      r[crypto_auth_hmacsha256_BYTES];
    uint8_t                      hdr[2];
    uint8_t                      node[SLHDSA_N];
    uint8_t                      secret[SLHDSA_N];
    uint8_t                      adrs[SLHDSA_ADRS_BYTES];
    uint8_t                      sub_adrs[SLHDSA_ADRS_BYTES];
    uint32_t                     fors_leaves[SLHDSA_FORS_TREES];
    uint32_t                     digits[SLHDSA_WOTS_CHAINS];
    uint64_t                     tree;
    uint32_t                     key_pair;
    uint32_t                     step;
    const uint8_t               *sk_seed = sk;
    const uint8_t               *sk_prf  = sk + SLHDSA_N;
    const uint8_t               *pk      = sk + 2U * SLHDSA_N;
    const uint8_t               *pk_seed = pk;
    const uint8_t               *pk_root = pk + SLHDSA_N;
    unsigned int                 i;
    unsigned int                 layer;

    slhdsa_ctx_init(&hctx, pk_seed);

    hdr[0] = 0U;
    hdr[1] = (uint8_t) ctxlen;
    crypto_auth_hmacsha256_init(&prf_st, sk_prf, SLHDSA_N);
    crypto_auth_hmacsha256_update(&prf_st, opt_rand, SLHDSA_N);
    crypto_auth_hmacsha256_update(&prf_st, hdr, sizeof hdr);
    crypto_auth_hmacsha256_update(&prf_st, ctx, ctxlen);
    crypto_auth_hmacsha256_update(&prf_st, m, mlen);
    crypto_auth_hmacsha256_final(&prf_st, r);
    slhdsa_sig_write(writer, r, SLHDSA_N);

    slhdsa_select_keys(fors_leaves, &tree, &key_pair, r, pk, ctx, ctxlen, m, mlen);

    slhdsa_adrs_set_layer_tree(adrs, 0U, tree);
    slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_FORS_ROOTS, key_pair);
    slhdsa_thash_init(&roots_st, &hctx, sub_adrs);

    for (i = 0U; i < SLHDSA_FORS_TREES; i++) {
        slhdsa_prf(secret, &hctx, sk_seed, adrs, SLHDSA_ADRS_FORS_PRF, key_pair, 0U,
                   fors_leaves[i]);
        slhdsa_sig_write(writer, secret, SLHDSA_N);
        slhdsa_treehash(node, writer, &hctx, sk_seed, adrs, key_pair, fors_leaves[i], 1);
        crypto_hash_sha256_update(&roots_st, node, SLHDSA_N);
    }
    slhdsa_thash_final(node, &roots_st);

    for (layer = 0U; layer < SLHDSA_D; layer++) {
        slhdsa_adrs_set_layer_tree(adrs, (uint8_t) layer, tree);
        slhdsa_wots_digits(digits, node);

        slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_WOTS_HASH, key_pair);
        for (i = 0U; i < SLHDSA_WOTS_CHAINS; i++) {
            slhdsa_prf(secret, &hctx, sk_seed, adrs, SLHDSA_ADRS_WOTS_PRF, key_pair, i, 0U);
            for (step = 0U; step < digits[i]; step++) {
                slhdsa_adrs_set_words(sub_adrs, i, step);
                slhdsa_thash(secret, &hctx, sub_adrs, secret, SLHDSA_N);
            }
            slhdsa_sig_write(writer, secret, SLHDSA_N);
        }

        slhdsa_treehash(node, writer, &hctx, sk_seed, adrs, key_pair, key_pair, 0);
        key_pair = (uint32_t) tree & SLHDSA_XMSS_LEAF_MASK;
        tree >>= SLHDSA_XMSS_HEIGHT;
    }

    return crypto_verify_16(node, pk_root);
}

static int
slhdsa_verify_core(const uint8_t  sig[crypto_pqsign_slhdsa_sha2128s_BYTES],
                   const uint8_t *ctx, size_t ctxlen, const uint8_t *m, unsigned long long mlen,
                   const uint8_t  pk[crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES])
{
    slhdsa_ctx               hctx;
    crypto_hash_sha256_state roots_st;
    uint8_t                  adrs[SLHDSA_ADRS_BYTES];
    uint8_t                  sub_adrs[SLHDSA_ADRS_BYTES];
    uint8_t                  node[SLHDSA_N];
    uint8_t                  nodes[SLHDSA_WOTS_CHAINS * SLHDSA_N];
    uint32_t                 digits[SLHDSA_WOTS_CHAINS];
    uint32_t                 fors_leaves[SLHDSA_FORS_TREES];
    uint64_t                 tree;
    uint32_t                 key_pair;
    const uint8_t           *r        = sig;
    const uint8_t           *fors_sig = sig + SLHDSA_N;
    const uint8_t           *ht_sig   = fors_sig + SLHDSA_FORS_TREES * SLHDSA_FORS_SIGBYTES;
    unsigned int             i;
    unsigned int             layer;

    slhdsa_ctx_init(&hctx, pk);
    slhdsa_select_keys(fors_leaves, &tree, &key_pair, r, pk, ctx, ctxlen, m, mlen);

    slhdsa_adrs_set_layer_tree(adrs, 0U, tree);
    slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_FORS_ROOTS, key_pair);
    slhdsa_thash_init(&roots_st, &hctx, sub_adrs);

    slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_FORS_TREE, key_pair);
    for (i = 0U; i < SLHDSA_FORS_TREES; i++) {
        const uint8_t *tsig = fors_sig + (size_t) i * SLHDSA_FORS_SIGBYTES;

        slhdsa_adrs_set_words(sub_adrs, 0U, fors_leaves[i]);
        slhdsa_thash(node, &hctx, sub_adrs, tsig, SLHDSA_N);
        slhdsa_root_from_path(node, &hctx, sub_adrs, fors_leaves[i], tsig + SLHDSA_N,
                              SLHDSA_FORS_HEIGHT);
        crypto_hash_sha256_update(&roots_st, node, SLHDSA_N);
    }
    slhdsa_thash_final(node, &roots_st);

    for (layer = 0U; layer < SLHDSA_D; layer++) {
        const uint8_t *lsig = ht_sig + (size_t) layer * SLHDSA_XMSS_SIGBYTES;

        slhdsa_adrs_set_layer_tree(adrs, (uint8_t) layer, tree);
        slhdsa_wots_digits(digits, node);
        memcpy(nodes, lsig, sizeof nodes);
        slhdsa_wots_pk(node, nodes, &hctx, adrs, key_pair, digits);
        slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_TREE, 0U);
        slhdsa_root_from_path(node, &hctx, sub_adrs, key_pair, lsig + SLHDSA_WOTS_CHAINS * SLHDSA_N,
                              SLHDSA_XMSS_HEIGHT);
        key_pair = (uint32_t) tree & SLHDSA_XMSS_LEAF_MASK;
        tree >>= SLHDSA_XMSS_HEIGHT;
    }

    return crypto_verify_16(node, pk + SLHDSA_N);
}

int
slhdsa_sha2128s_ref_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed)
{
    slhdsa_ctx hctx;
    uint8_t    adrs[SLHDSA_ADRS_BYTES];
    uint8_t    root[SLHDSA_N];

    COMPILER_ASSERT(crypto_pqsign_slhdsa_sha2128s_SEEDBYTES == 3U * SLHDSA_N);
    COMPILER_ASSERT(crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES == 2U * SLHDSA_N);
    COMPILER_ASSERT(crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES == 4U * SLHDSA_N);
    COMPILER_ASSERT(crypto_pqsign_slhdsa_sha2128s_BYTES ==
                    SLHDSA_N + SLHDSA_FORS_TREES * SLHDSA_FORS_SIGBYTES +
                        SLHDSA_D * SLHDSA_XMSS_SIGBYTES);
    COMPILER_ASSERT(SLHDSA_N == crypto_verify_16_BYTES);

    slhdsa_ctx_init(&hctx, seed + 2U * SLHDSA_N);
    slhdsa_adrs_set_layer_tree(adrs, (uint8_t) (SLHDSA_D - 1U), 0U);
    slhdsa_treehash(root, NULL, &hctx, seed, adrs, 0U, 0U, 0);

    memmove(sk, seed, crypto_pqsign_slhdsa_sha2128s_SEEDBYTES);
    memcpy(sk + crypto_pqsign_slhdsa_sha2128s_SEEDBYTES, root, SLHDSA_N);
    memcpy(pk, sk + 2U * SLHDSA_N, crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES);

    return 0;
}

int
slhdsa_sha2128s_ref_keypair(unsigned char *pk, unsigned char *sk)
{
    unsigned char seed[crypto_pqsign_slhdsa_sha2128s_SEEDBYTES];
    int           ret;

    randombytes_buf(seed, sizeof seed);
    ret = slhdsa_sha2128s_ref_seed_keypair(pk, sk, seed);
    sodium_memzero(seed, sizeof seed);

    return ret;
}

int
slhdsa_sha2128s_ref_sign_detached(unsigned char *sig, unsigned long long *siglen_p,
                                  const unsigned char *m, unsigned long long mlen,
                                  const unsigned char *ctx, size_t ctxlen,
                                  const unsigned char *sk)
{
    const volatile uint8_t *opt_rand;
    uint8_t                 rnd[SLHDSA_N];
    uint8_t                 rnd_pass[SLHDSA_N];
    slhdsa_sig_writer       writer;
    unsigned int            pass;
    unsigned int            i;
    int                     ret = -1;

    if (ctxlen > crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX ||
        mlen > crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX) {
        goto end;
    }
    randombytes_buf(rnd, sizeof rnd);
    opt_rand = rnd;

    for (pass = 0U; pass < SLHDSA_PASSES; pass++) {
        for (i = 0U; i < SLHDSA_N; i++) {
            rnd_pass[i] = opt_rand[i];
        }
        writer.sig          = sig;
        writer.pos          = 0U;
        writer.diff         = 0U;
        writer.compare_only = (pass != 0U);
        writer.err          = 0;

        if (slhdsa_sign_pass(&writer, ctx, ctxlen, m, mlen, sk, rnd_pass) != 0 ||
            writer.err != 0 || writer.pos != crypto_pqsign_slhdsa_sha2128s_BYTES ||
            (writer.diff | optblocker_u32) != 0U) {
            goto end;
        }
    }
    ret = slhdsa_verify_core(sig, ctx, ctxlen, m, mlen, sk + 2U * SLHDSA_N);

end:
    if (ret != 0) {
        sodium_memzero(sig, crypto_pqsign_slhdsa_sha2128s_BYTES);
    }
    if (siglen_p != NULL) {
        *siglen_p = (ret == 0) ? crypto_pqsign_slhdsa_sha2128s_BYTES : 0U;
    }
    return ret;
}

int
slhdsa_sha2128s_ref_verify_detached(const unsigned char *sig, const unsigned char *m,
                                    unsigned long long mlen, const unsigned char *ctx,
                                    size_t ctxlen, const unsigned char *pk)
{
    if (ctxlen > crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX ||
        mlen > crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX) {
        return -1;
    }
    return slhdsa_verify_core(sig, ctx, ctxlen, m, mlen, pk);
}
