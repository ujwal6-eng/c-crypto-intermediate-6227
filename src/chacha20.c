#include "../include/chacha20.h"

#define ROTL32(v, c) (((v) << (c)) | ((v) >> (32 - (c))))

#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d,  8); \
    c += d; b ^= c; b = ROTL32(b,  7);

static uint32_t load32_le(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           (((uint32_t)src[1]) << 8) |
           (((uint32_t)src[2]) << 16) |
           (((uint32_t)src[3]) << 24);
}

static void store32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v);
    dst[1] = (uint8_t)(v >> 8);
    dst[2] = (uint8_t)(v >> 16);
    dst[3] = (uint8_t)(v >> 24);
}

void chacha20_init(ChaCha20_CTX *ctx, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter) {
    /* Constants "expand 32-byte k" */
    ctx->state[0]  = 0x61707865;
    ctx->state[1]  = 0x3320646e;
    ctx->state[2]  = 0x79622d32;
    ctx->state[3]  = 0x6b206574;

    /* Key */
    for (int i = 0; i < 8; i++) {
        ctx->state[4 + i] = load32_le(key + i * 4);
    }

    /* Counter */
    ctx->state[12] = counter;

    /* Nonce (96 bits) */
    ctx->state[13] = load32_le(nonce);
    ctx->state[14] = load32_le(nonce + 4);
    ctx->state[15] = load32_le(nonce + 8);
}

static void chacha20_block(const ChaCha20_CTX *ctx, uint8_t out[64]) {
    uint32_t x[16];
    for (int i = 0; i < 16; i++) {
        x[i] = ctx->state[i];
    }

    /* 10 double rounds = 20 rounds */
    for (int i = 0; i < 10; i++) {
        /* Column rounds */
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);

        /* Diagonal rounds */
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }

    for (int i = 0; i < 16; i++) {
        store32_le(out + i * 4, x[i] + ctx->state[i]);
    }
}

void chacha20_crypt(ChaCha20_CTX *ctx, const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t key_stream[64];
    while (len > 0) {
        chacha20_block(ctx, key_stream);
        ctx->state[12]++; /* Increment block counter */

        size_t block_take = (len < 64) ? len : 64;
        for (size_t i = 0; i < block_take; i++) {
            out[i] = in[i] ^ key_stream[i];
        }

        in += block_take;
        out += block_take;
        len -= block_take;
    }
}
