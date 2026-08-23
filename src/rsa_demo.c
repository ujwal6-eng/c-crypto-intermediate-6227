#include "../include/rsa_demo.h"
#include "../include/diffie_hellman.h"


static int64_t gcd_extended(int64_t a, int64_t b, int64_t *x, int64_t *y) {
    if (a == 0) {
        *x = 0;
        *y = 1;
        return b;
    }
    int64_t x1, y1;
    int64_t gcd = gcd_extended(b % a, a, &x1, &y1);
    *x = y1 - (b / a) * x1;
    *y = x1;
    return gcd;
}

static int64_t mod_inverse(int64_t e, int64_t phi) {
    int64_t x, y;
    int64_t g = gcd_extended(e, phi, &x, &y);
    if (g != 1) return -1;
    return (x % phi + phi) % phi;
}

bool rsa_generate_keys(uint64_t p, uint64_t q, RSA_PublicKey *pub, RSA_PrivateKey *priv) {
    if (p <= 1 || q <= 1 || p == q) return false;
    uint64_t n = p * q;
    uint64_t phi = (p - 1) * (q - 1);

    uint64_t e = 65537;
    int64_t d = -1;
    if (e < phi) {
        d = mod_inverse((int64_t)e, (int64_t)phi);
    }
    if (d <= 0) {
        for (e = 3; e < phi; e += 2) {
            d = mod_inverse((int64_t)e, (int64_t)phi);
            if (d > 0) break;
        }
    }
    if (d <= 0) return false;

    pub->n = n;
    pub->e = e;
    priv->n = n;
    priv->d = (uint64_t)d;
    return true;
}

uint64_t rsa_encrypt(uint64_t message, const RSA_PublicKey *pub) {
    return mod_exp(message, pub->e, pub->n);
}

uint64_t rsa_decrypt(uint64_t cipher, const RSA_PrivateKey *priv) {
    return mod_exp(cipher, priv->d, priv->n);
}

void run_rsa_demo(void) {
    print_crypto_header("RSA Asymmetric Encryption & Key Generation Lab");

    uint64_t p = 61;
    uint64_t q = 53;
    printf("Chosen Primes: p = %llu, q = %llu\n", p, q);

    RSA_PublicKey pub;
    RSA_PrivateKey priv;
    if (!rsa_generate_keys(p, q, &pub, &priv)) {
        printf("%sKey generation failed!%s\n", COLOR_RED, COLOR_RESET);
        press_enter_to_continue();
        return;
    }

    printf("1. Key Pair Generated:\n");
    printf("   Modulus (n = p*q):       %s%llu%s\n", COLOR_CYAN, pub.n, COLOR_RESET);
    printf("   Public Exponent (e):     %s%llu%s\n", COLOR_GREEN, pub.e, COLOR_RESET);
    printf("   Private Exponent (d):    %s%llu%s (e*d = 1 mod phi)\n\n", COLOR_MAGENTA, priv.d, COLOR_RESET);

    uint64_t message = 42;
    printf("2. Original Numeric Message (m < n): %s%llu%s\n", COLOR_BOLD, message, COLOR_RESET);

    uint64_t cipher = rsa_encrypt(message, &pub);
    printf("3. Encrypted Ciphertext c = m^e mod n: %s%llu%s\n", COLOR_YELLOW, cipher, COLOR_RESET);

    uint64_t decrypted = rsa_decrypt(cipher, &priv);
    printf("4. Decrypted Plaintext m = c^d mod n:  %s%llu%s\n\n", COLOR_GREEN, decrypted, COLOR_RESET);

    if (decrypted == message) {
        printf("%s[SUCCESS] RSA math cycle successfully verified!%s\n", COLOR_GREEN, COLOR_RESET);
    }

    press_enter_to_continue();
}
