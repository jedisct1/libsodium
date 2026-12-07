#ifndef crypto_pqsign_slhdsa_sha2128s_H
#define crypto_pqsign_slhdsa_sha2128s_H

#include <stddef.h>

#include "export.h"

#ifdef __cplusplus
#    ifdef __GNUC__
#        pragma GCC diagnostic ignored "-Wlong-long"
#    endif
extern "C" {
#endif

#define crypto_pqsign_slhdsa_sha2128s_BYTES 7856U
SODIUM_EXPORT
size_t crypto_pqsign_slhdsa_sha2128s_bytes(void);

#define crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES 32U
SODIUM_EXPORT
size_t crypto_pqsign_slhdsa_sha2128s_publickeybytes(void);

#define crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES 64U
SODIUM_EXPORT
size_t crypto_pqsign_slhdsa_sha2128s_secretkeybytes(void);

#define crypto_pqsign_slhdsa_sha2128s_SEEDBYTES 48U
SODIUM_EXPORT
size_t crypto_pqsign_slhdsa_sha2128s_seedbytes(void);

#define crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX 255U
SODIUM_EXPORT
size_t crypto_pqsign_slhdsa_sha2128s_contextbytes_max(void);

/* The message isn't the only thing hashed, so this stays well under what SHA-256 can take */
#define crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX \
    SODIUM_MIN(SODIUM_SIZE_MAX - crypto_pqsign_slhdsa_sha2128s_BYTES, (1ULL << 60) - 1ULL)
SODIUM_EXPORT
size_t crypto_pqsign_slhdsa_sha2128s_messagebytes_max(void);

SODIUM_EXPORT
int crypto_pqsign_slhdsa_sha2128s_seed_keypair(
    unsigned char       pk[crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES],
    unsigned char       sk[crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES],
    const unsigned char seed[crypto_pqsign_slhdsa_sha2128s_SEEDBYTES])
    __attribute__((nonnull));

SODIUM_EXPORT
int crypto_pqsign_slhdsa_sha2128s_keypair(
    unsigned char pk[crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES],
    unsigned char sk[crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES])
    __attribute__((nonnull));

SODIUM_EXPORT
int crypto_pqsign_slhdsa_sha2128s_detached(
    unsigned char        sig[crypto_pqsign_slhdsa_sha2128s_BYTES],
    unsigned long long  *siglen_p,
    const unsigned char *m,
    unsigned long long   mlen,
    const unsigned char  sk[crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES])
    __attribute__((nonnull(1, 5)));

SODIUM_EXPORT
int crypto_pqsign_slhdsa_sha2128s_detached_ctx(
    unsigned char        sig[crypto_pqsign_slhdsa_sha2128s_BYTES],
    unsigned long long  *siglen_p,
    const unsigned char *m,
    unsigned long long   mlen,
    const unsigned char *ctx,
    size_t               ctxlen,
    const unsigned char  sk[crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES])
    __attribute__((nonnull(1, 7)));

SODIUM_EXPORT
int crypto_pqsign_slhdsa_sha2128s_verify_detached(
    const unsigned char  sig[crypto_pqsign_slhdsa_sha2128s_BYTES],
    const unsigned char *m,
    unsigned long long   mlen,
    const unsigned char  pk[crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES])
    __attribute__((warn_unused_result)) __attribute__((nonnull(1, 4)));

SODIUM_EXPORT
int crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(
    const unsigned char  sig[crypto_pqsign_slhdsa_sha2128s_BYTES],
    const unsigned char *m,
    unsigned long long   mlen,
    const unsigned char *ctx,
    size_t               ctxlen,
    const unsigned char  pk[crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES])
    __attribute__((warn_unused_result)) __attribute__((nonnull(1, 6)));

#ifdef __cplusplus
}
#endif

#endif
