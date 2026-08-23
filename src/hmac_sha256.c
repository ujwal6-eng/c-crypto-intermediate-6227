#include "../include/hmac_sha256.h"

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out_mac[SHA256_DIGEST_SIZE]) {
    uint8_t k[SHA256_BLOCK_SIZE];
    memset(k, 0, sizeof(k));

    if (key_len > SHA256_BLOCK_SIZE) {
        sha256_hash(key, key_len, k);
    } else {
        memcpy(k, key, key_len);
    }

    uint8_t k_ipad[SHA256_BLOCK_SIZE];
    uint8_t k_opad[SHA256_BLOCK_SIZE];
    for (int i = 0; i < SHA256_BLOCK_SIZE; i++) {
        k_ipad[i] = k[i] ^ 0x36;
        k_opad[i] = k[i] ^ 0x5C;
    }

    /* Inner hash: H(K ^ ipad || data) */
    SHA256_CTX ctx;
    uint8_t inner_digest[SHA256_DIGEST_SIZE];
    sha256_init(&ctx);
    sha256_update(&ctx, k_ipad, SHA256_BLOCK_SIZE);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner_digest);

    /* Outer hash: H(K ^ opad || inner_digest) */
    sha256_init(&ctx);
    sha256_update(&ctx, k_opad, SHA256_BLOCK_SIZE);
    sha256_update(&ctx, inner_digest, SHA256_DIGEST_SIZE);
    sha256_final(&ctx, out_mac);
}

void hmac_sha256_hex(const char *key_str, const char *msg_str, char out_hex[65]) {
    uint8_t mac[SHA256_DIGEST_SIZE];
    hmac_sha256((const uint8_t*)key_str, strlen(key_str),
                (const uint8_t*)msg_str, strlen(msg_str), mac);
    bytes_to_hex_str(mac, SHA256_DIGEST_SIZE, out_hex);
}
