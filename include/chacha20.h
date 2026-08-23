#ifndef CHACHA20_H
#define CHACHA20_H

#include "crypto_common.h"

typedef struct {
    uint32_t state[16];
} ChaCha20_CTX;

void chacha20_init(ChaCha20_CTX *ctx, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter);
void chacha20_crypt(ChaCha20_CTX *ctx, const uint8_t *in, uint8_t *out, size_t len);

#endif /* CHACHA20_H */
