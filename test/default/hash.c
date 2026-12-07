
#define TEST_NAME "hash"
#include "cmptest.h"

static unsigned char x[] = "testing\n";
static unsigned char x2[] =
    "The Conscience of a Hacker is a small essay written January 8, 1986 by a "
    "computer security hacker who went by the handle of The Mentor, who "
    "belonged to the 2nd generation of Legion of Doom.";
static unsigned char h[crypto_hash_BYTES];

#define SHA256_MAX_LEN 320

static void
sha256_lengths(void)
{
    static const size_t      chunk_sizes[] = { 1, 63, 64, 65, 200 };
    crypto_hash_sha256_state acc_st;
    crypto_hash_sha256_state st;
    const unsigned char     *in;
    unsigned char           *msg;
    unsigned char            h1[crypto_hash_sha256_BYTES];
    unsigned char            h2[crypto_hash_sha256_BYTES];
    size_t                   chunk;
    size_t                   len;
    size_t                   i;
    size_t                   j;

    msg = (unsigned char *) sodium_malloc(SHA256_MAX_LEN);
    for (i = 0; i < SHA256_MAX_LEN; i++) {
        msg[i] = (unsigned char) (i * 7U + (i >> 8));
    }
    crypto_hash_sha256_init(&acc_st);
    for (len = 0; len <= SHA256_MAX_LEN; len++) {
        /* Inputs end right at the guard page to catch overreads, and start at every alignment */
        in = msg + SHA256_MAX_LEN - len;
        crypto_hash_sha256(h1, in, len);
        crypto_hash_sha256_update(&acc_st, h1, sizeof h1);

        for (j = 0; j < sizeof chunk_sizes / sizeof chunk_sizes[0]; j++) {
            crypto_hash_sha256_init(&st);
            i = 0;
            while (i < len) {
                chunk = len - i < chunk_sizes[j] ? len - i : chunk_sizes[j];
                crypto_hash_sha256_update(&st, in + i, chunk);
                i += chunk;
            }
            crypto_hash_sha256_final(&st, h2);
            assert(memcmp(h1, h2, sizeof h1) == 0);
        }
    }
    crypto_hash_sha256_final(&acc_st, h1);
    for (i = 0; i < crypto_hash_sha256_BYTES; ++i) {
        printf("%02x", (unsigned int) h1[i]);
    }
    printf("\n");
    sodium_free(msg);
}

int
main(void)
{
    size_t i;

    crypto_hash(h, x, sizeof x - 1U);
    for (i = 0; i < crypto_hash_BYTES; ++i) {
        printf("%02x", (unsigned int) h[i]);
    }
    printf("\n");
    crypto_hash(h, x2, sizeof x2 - 1U);
    for (i = 0; i < crypto_hash_BYTES; ++i) {
        printf("%02x", (unsigned int) h[i]);
    }
    printf("\n");
    crypto_hash_sha256(h, x, sizeof x - 1U);
    for (i = 0; i < crypto_hash_sha256_BYTES; ++i) {
        printf("%02x", (unsigned int) h[i]);
    }
    printf("\n");
    crypto_hash_sha256(h, x2, sizeof x2 - 1U);
    for (i = 0; i < crypto_hash_sha256_BYTES; ++i) {
        printf("%02x", (unsigned int) h[i]);
    }
    printf("\n");

    sha256_lengths();

    assert(crypto_hash_bytes() > 0U);
    assert(strcmp(crypto_hash_primitive(), "sha512") == 0);
    assert(crypto_hash_sha256_bytes() > 0U);
    assert(crypto_hash_sha512_bytes() >= crypto_hash_sha256_bytes());
    assert(crypto_hash_sha512_bytes() == crypto_hash_bytes());
    assert(crypto_hash_sha256_statebytes() == sizeof(crypto_hash_sha256_state));
    assert(crypto_hash_sha512_statebytes() == sizeof(crypto_hash_sha512_state));

    return 0;
}
