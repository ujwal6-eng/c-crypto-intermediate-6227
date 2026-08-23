#include "../include/diffie_hellman.h"
#include <time.h>

uint64_t mod_exp(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t res = 1;
    base = base % mod;
    while (exp > 0) {
        if (exp % 2 == 1) {
            res = (res * base) % mod;
        }
        exp = exp >> 1;
        base = (base * base) % mod;
    }
    return res;
}

void run_diffie_hellman_simulation(void) {
    print_crypto_header("Diffie-Hellman Key Exchange (DHKE) Lab");

    /* Standard educational safe prime p and generator g */
    uint64_t p = 1000000007ULL; /* Large prime */
    uint64_t g = 5;            /* Generator */

    printf("Public Domain Parameters:\n");
    printf("  Prime Modulus (p):    %s%llu%s\n", COLOR_CYAN, p, COLOR_RESET);
    printf("  Generator Base (g):   %s%llu%s\n\n", COLOR_CYAN, g, COLOR_RESET);

    srand((unsigned int)time(NULL));
    uint64_t alice_private = (rand() % 90000) + 10000;
    uint64_t bob_private   = (rand() % 90000) + 10000;

    printf("Step 1: Private Secret Generation:\n");
    printf("  Alice chooses secret a = %s%llu%s (Kept secret)\n", COLOR_MAGENTA, alice_private, COLOR_RESET);
    printf("  Bob chooses secret   b = %s%llu%s (Kept secret)\n\n", COLOR_MAGENTA, bob_private, COLOR_RESET);

    printf("Step 2: Public Key Computation (A = g^a mod p, B = g^b mod p):\n");
    uint64_t alice_public = mod_exp(g, alice_private, p);
    uint64_t bob_public   = mod_exp(g, bob_private, p);
    printf("  Alice sends public A = %s%llu%s over insecure channel -> Bob\n", COLOR_GREEN, alice_public, COLOR_RESET);
    printf("  Bob sends public   B = %s%llu%s over insecure channel -> Alice\n\n", COLOR_GREEN, bob_public, COLOR_RESET);

    printf("Step 3: Shared Secret Derivation:\n");
    uint64_t alice_shared = mod_exp(bob_public, alice_private, p);   /* B^a mod p */
    uint64_t bob_shared   = mod_exp(alice_public, bob_private, p);   /* A^b mod p */

    printf("  Alice computes: (B)^a mod p = %s%llu%s\n", COLOR_YELLOW, alice_shared, COLOR_RESET);
    printf("  Bob computes:   (A)^b mod p = %s%llu%s\n\n", COLOR_YELLOW, bob_shared, COLOR_RESET);

    if (alice_shared == bob_shared) {
        printf("%s[SUCCESS] Both parties derived the exact same shared symmetric secret: %llu%s\n", 
               COLOR_GREEN, alice_shared, COLOR_RESET);
        printf("An eavesdropper seeing only 'g', 'p', 'A', and 'B' cannot easily compute the secret\n"
               "without solving the computationally hard Discrete Logarithm Problem (DLP).\n");
    } else {
        printf("%s[ERROR] Key exchange mismatch!%s\n", COLOR_RED, COLOR_RESET);
    }

    press_enter_to_continue();
}
