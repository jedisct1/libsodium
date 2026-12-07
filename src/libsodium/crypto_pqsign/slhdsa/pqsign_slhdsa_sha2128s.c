#include "crypto_pqsign_slhdsa_sha2128s.h"
#include "ref/pqsign_slhdsa_sha2128s_ref.h"

size_t
crypto_pqsign_slhdsa_sha2128s_bytes(void)
{
    return crypto_pqsign_slhdsa_sha2128s_BYTES;
}

size_t
crypto_pqsign_slhdsa_sha2128s_publickeybytes(void)
{
    return crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES;
}

size_t
crypto_pqsign_slhdsa_sha2128s_secretkeybytes(void)
{
    return crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES;
}

size_t
crypto_pqsign_slhdsa_sha2128s_seedbytes(void)
{
    return crypto_pqsign_slhdsa_sha2128s_SEEDBYTES;
}

size_t
crypto_pqsign_slhdsa_sha2128s_contextbytes_max(void)
{
    return crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX;
}

size_t
crypto_pqsign_slhdsa_sha2128s_messagebytes_max(void)
{
    return crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX;
}

int
crypto_pqsign_slhdsa_sha2128s_seed_keypair(unsigned char *pk, unsigned char *sk,
                                           const unsigned char *seed)
{
    return slhdsa_sha2128s_ref_seed_keypair(pk, sk, seed);
}

int
crypto_pqsign_slhdsa_sha2128s_keypair(unsigned char *pk, unsigned char *sk)
{
    return slhdsa_sha2128s_ref_keypair(pk, sk);
}

int
crypto_pqsign_slhdsa_sha2128s_detached(unsigned char *sig, unsigned long long *siglen_p,
                                       const unsigned char *m, unsigned long long mlen,
                                       const unsigned char *sk)
{
    return slhdsa_sha2128s_ref_sign_detached(sig, siglen_p, m, mlen, NULL, 0, sk);
}

int
crypto_pqsign_slhdsa_sha2128s_detached_ctx(unsigned char *sig, unsigned long long *siglen_p,
                                           const unsigned char *m, unsigned long long mlen,
                                           const unsigned char *ctx, size_t ctxlen,
                                           const unsigned char *sk)
{
    return slhdsa_sha2128s_ref_sign_detached(sig, siglen_p, m, mlen, ctx, ctxlen, sk);
}

int
crypto_pqsign_slhdsa_sha2128s_verify_detached(const unsigned char *sig, const unsigned char *m,
                                              unsigned long long mlen, const unsigned char *pk)
{
    return slhdsa_sha2128s_ref_verify_detached(sig, m, mlen, NULL, 0, pk);
}

int
crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(const unsigned char *sig,
                                                  const unsigned char *m,
                                                  unsigned long long mlen,
                                                  const unsigned char *ctx, size_t ctxlen,
                                                  const unsigned char *pk)
{
    return slhdsa_sha2128s_ref_verify_detached(sig, m, mlen, ctx, ctxlen, pk);
}
