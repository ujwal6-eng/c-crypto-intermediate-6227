#ifndef RSA_DEMO_H
#define RSA_DEMO_H

#include "crypto_common.h"

typedef struct {
    uint64_t n;
    uint64_t e;
} RSA_PublicKey;

typedef struct {
    uint64_t n;
    uint64_t d;
} RSA_PrivateKey;

bool rsa_generate_keys(uint64_t p, uint64_t q, RSA_PublicKey *pub, RSA_PrivateKey *priv);
uint64_t rsa_encrypt(uint64_t message, const RSA_PublicKey *pub);
uint64_t rsa_decrypt(uint64_t cipher, const RSA_PrivateKey *priv);
void run_rsa_demo(void);

#endif /* RSA_DEMO_H */
