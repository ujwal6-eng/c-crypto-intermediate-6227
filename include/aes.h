#ifndef AES_H
#define AES_H

#include "crypto_common.h"

#define AES_BLOCK_SIZE 16
#define AES_KEY_SIZE_128 16
#define AES_ROUNDS_128 10

typedef struct {
    uint32_t round_keys[4 * (AES_ROUNDS_128 + 1)];
} AES_Key_Schedule;

void aes128_key_expansion(const uint8_t key[AES_KEY_SIZE_128], AES_Key_Schedule *ks);
void aes128_encrypt_block(const uint8_t in[AES_BLOCK_SIZE], uint8_t out[AES_BLOCK_SIZE], const AES_Key_Schedule *ks);
void aes128_decrypt_block(const uint8_t in[AES_BLOCK_SIZE], uint8_t out[AES_BLOCK_SIZE], const AES_Key_Schedule *ks);

/* CBC Mode with PKCS#7 padding */
size_t aes128_cbc_encrypt(const uint8_t *plaintext, size_t pt_len,
                          const uint8_t key[AES_KEY_SIZE_128],
                          const uint8_t iv[AES_BLOCK_SIZE],
                          uint8_t *ciphertext);

bool aes128_cbc_decrypt(const uint8_t *ciphertext, size_t ct_len,
                        const uint8_t key[AES_KEY_SIZE_128],
                        const uint8_t iv[AES_BLOCK_SIZE],
                        uint8_t *plaintext, size_t *out_pt_len);

#endif /* AES_H */
