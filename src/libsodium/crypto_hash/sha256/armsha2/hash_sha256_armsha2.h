#ifndef hash_sha256_armsha2_H
#define hash_sha256_armsha2_H

#include <stddef.h>
#include <stdint.h>

#include "private/quirks.h"

void sha256_transform_armsha2(uint32_t state[8], const unsigned char *in, size_t blocks);

#endif
