#ifndef sha256_transform_H
#define sha256_transform_H

#include <stddef.h>
#include <stdint.h>

void _crypto_hash_sha256_transform(uint32_t state[8], const unsigned char *in, size_t blocks);

#endif
