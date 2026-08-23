#ifndef HMAC_SHA256_H
#define HMAC_SHA256_H

#include "sha256.h"

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out_mac[SHA256_DIGEST_SIZE]);

void hmac_sha256_hex(const char *key_str, const char *msg_str, char out_hex[65]);

#endif /* HMAC_SHA256_H */
