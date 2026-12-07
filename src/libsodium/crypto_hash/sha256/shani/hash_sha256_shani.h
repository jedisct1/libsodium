#ifndef hash_sha256_shani_H
#define hash_sha256_shani_H

#include <stddef.h>
#include <stdint.h>

#include "private/quirks.h"

void sha256_transform_shani(uint32_t state[8], const unsigned char *in, size_t blocks);

#endif
