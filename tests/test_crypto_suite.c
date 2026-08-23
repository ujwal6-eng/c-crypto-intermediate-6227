#include "../include/crypto_common.h"
#include "../include/sha256.h"
#include "../include/hmac_sha256.h"
#include "../include/aes.h"
#include "../include/chacha20.h"
#include "../include/diffie_hellman.h"
#include "../include/rsa_demo.h"
#include "../include/base64.h"

static int g_pass = 0;
static int g_total = 0;

#define CRYPTO_TEST_ASSERT(cond, name) do { \
    g_total++; \
    if (cond) { \
        printf("  %s[PASS]%s %s\n", COLOR_GREEN, COLOR_RESET, name); \
        g_pass++; \
    } else { \
        printf("  %s[FAIL]%s %s (Line %d)\n", COLOR_RED, COLOR_RESET, name, __LINE__); \
    } \
} while(0)

void test_sha256_vectors(void) {
    printf("\n%s--- Testing SHA-256 (NIST Test Vectors) ---%s\n", COLOR_CYAN, COLOR_RESET);

    char digest_hex[65];

    /* Test 1: Empty string "" -> e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
    sha256_hash_string("", digest_hex);
    CRYPTO_TEST_ASSERT(strcmp(digest_hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
                       "SHA-256('') empty input");

    /* Test 2: "abc" -> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad */
    sha256_hash_string("abc", digest_hex);
    CRYPTO_TEST_ASSERT(strcmp(digest_hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                       "SHA-256('abc') NIST vector");

    /* Test 3: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" */
    sha256_hash_string("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", digest_hex);
    CRYPTO_TEST_ASSERT(strcmp(digest_hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
                       "SHA-256 multi-block message");
}

void test_hmac_sha256_vectors(void) {
    printf("\n%s--- Testing HMAC-SHA256 (RFC 4231 Vectors) ---%s\n", COLOR_CYAN, COLOR_RESET);

    char hmac_out[65];
    /* Key: "key", Data: "The quick brown fox jumps over the lazy dog" */
    hmac_sha256_hex("key", "The quick brown fox jumps over the lazy dog", hmac_out);
    CRYPTO_TEST_ASSERT(strcmp(hmac_out, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8") == 0,
                       "HMAC-SHA256 Fox vector");
}

void test_aes_suite(void) {
    printf("\n%s--- Testing AES-128 ECB & CBC Modes ---%s\n", COLOR_CYAN, COLOR_RESET);

    /* NIST SP 800-38A AES ECB Single Block Vector */
    uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    uint8_t pt[16] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a
    };
    uint8_t expected_ct[16] = {
        0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
        0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97
    };

    AES_Key_Schedule ks;
    aes128_key_expansion(key, &ks);

    uint8_t ct[16];
    aes128_encrypt_block(pt, ct, &ks);
    CRYPTO_TEST_ASSERT(memcmp(ct, expected_ct, 16) == 0, "AES-128 ECB Block Encryption");

    uint8_t decrypted[16];
    aes128_decrypt_block(ct, decrypted, &ks);
    CRYPTO_TEST_ASSERT(memcmp(decrypted, pt, 16) == 0, "AES-128 ECB Block Decryption");

    /* CBC Mode Roundtrip */
    uint8_t iv[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    const char *msg = "Cryptography in C with AES-CBC!";
    uint8_t cbc_ct[64];
    size_t cbc_ct_len = aes128_cbc_encrypt((const uint8_t*)msg, strlen(msg), key, iv, cbc_ct);
    CRYPTO_TEST_ASSERT(cbc_ct_len % 16 == 0, "AES-CBC ciphertext padded to multiple of 16");

    uint8_t cbc_dec[64];
    size_t cbc_pt_len = 0;
    bool dec_ok = aes128_cbc_decrypt(cbc_ct, cbc_ct_len, key, iv, cbc_dec, &cbc_pt_len);
    CRYPTO_TEST_ASSERT(dec_ok && cbc_pt_len == strlen(msg) && memcmp(cbc_dec, msg, strlen(msg)) == 0,
                       "AES-CBC Encryption & Decryption Roundtrip");
}

void test_chacha20_suite(void) {
    printf("\n%s--- Testing ChaCha20 Stream Cipher ---%s\n", COLOR_CYAN, COLOR_RESET);

    uint8_t key[32] = {0};
    uint8_t nonce[12] = {0};
    const char *plain = "Hello ChaCha20!";
    size_t len = strlen(plain);

    ChaCha20_CTX ctx1, ctx2;
    chacha20_init(&ctx1, key, nonce, 1);
    uint8_t ct[32];
    chacha20_crypt(&ctx1, (const uint8_t*)plain, ct, len);

    chacha20_init(&ctx2, key, nonce, 1);
    uint8_t pt[32];
    chacha20_crypt(&ctx2, ct, pt, len);
    pt[len] = '\0';

    CRYPTO_TEST_ASSERT(strcmp((char*)pt, plain) == 0, "ChaCha20 Crypt Roundtrip");
}

void test_base64_suite(void) {
    printf("\n%s--- Testing Base64 Encoding & Decoding ---%s\n", COLOR_CYAN, COLOR_RESET);

    char b64[128];
    base64_encode((const uint8_t*)"Man", 3, b64, sizeof(b64));
    CRYPTO_TEST_ASSERT(strcmp(b64, "TWFu") == 0, "Base64('Man') -> 'TWFu'");

    base64_encode((const uint8_t*)"light work.", 11, b64, sizeof(b64));
    CRYPTO_TEST_ASSERT(strcmp(b64, "bGlnaHQgd29yay4=") == 0, "Base64('light work.') with padding");

    uint8_t dec[128];
    size_t dec_len = 0;
    base64_decode("bGlnaHQgd29yay4=", dec, &dec_len);
    dec[dec_len] = '\0';
    CRYPTO_TEST_ASSERT(strcmp((char*)dec, "light work.") == 0, "Base64 Decode roundtrip");
}

void test_asymmetric_suite(void) {
    printf("\n%s--- Testing Diffie-Hellman & RSA Math ---%s\n", COLOR_CYAN, COLOR_RESET);

    /* DH Mod Exp */
    uint64_t dh_calc = mod_exp(5, 3, 13); /* 125 mod 13 = 8 */
    CRYPTO_TEST_ASSERT(dh_calc == 8, "Modular Exponentiation mod_exp(5, 3, 13) == 8");

    /* RSA Cycle */
    RSA_PublicKey pub;
    RSA_PrivateKey priv;
    bool gen = rsa_generate_keys(61, 53, &pub, &priv);
    CRYPTO_TEST_ASSERT(gen == true, "RSA Key Generation (p=61, q=53)");

    uint64_t msg = 65;
    uint64_t cipher = rsa_encrypt(msg, &pub);
    uint64_t plain = rsa_decrypt(cipher, &priv);
    CRYPTO_TEST_ASSERT(plain == msg, "RSA Encrypt & Decrypt Cycle");
}

int main(void) {
    print_crypto_header("AUTOMATED CRYPTO TEST RUNNER (c-crypto-intermediate)");

    test_sha256_vectors();
    test_hmac_sha256_vectors();
    test_aes_suite();
    test_chacha20_suite();
    test_base64_suite();
    test_asymmetric_suite();

    printf("\n%s==============================================================%s\n", COLOR_CYAN, COLOR_RESET);
    printf("  Test Summary: %s%d / %d Passed%s\n", 
           (g_pass == g_total) ? COLOR_GREEN : COLOR_RED,
           g_pass, g_total, COLOR_RESET);
    printf("%s==============================================================%s\n\n", COLOR_CYAN, COLOR_RESET);

    return (g_pass == g_total) ? 0 : 1;
}
