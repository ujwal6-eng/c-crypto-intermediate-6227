#include "../include/crypto_quiz.h"

typedef struct {
    const char *question;
    const char *options[4];
    int correct_option;
    const char *explanation;
} CryptoQuizItem;

static CryptoQuizItem g_crypto_quiz[] = {
    {
        .question = "Why is ECB (Electronic Codebook) mode considered insecure for encrypting structured data?",
        .options = {
            "It requires 10x more CPU power.",
            "Identical plaintext blocks encrypt into identical ciphertext blocks, preserving visual/structural patterns.",
            "It does not support 128-bit keys.",
            "It always produces odd-length ciphertexts."
        },
        .correct_option = 2,
        .explanation = "ECB does not use an Initialization Vector (IV) or chaining, leaking patterns in plaintext (e.g. the famous ECB penguin)."
    },
    {
        .question = "What is the purpose of an HMAC (Hash-based Message Authentication Code)?",
        .options = {
            "To compress video files faster.",
            "To provide data integrity AND authentication using a shared secret key.",
            "To replace symmetric block ciphers.",
            "To generate RSA prime factors."
        },
        .correct_option = 2,
        .explanation = "HMAC verifies that a message has not been tampered with and was signed by someone possessing the secret key."
    },
    {
        .question = "What prevents timing side-channel attacks during cryptographic comparisons (e.g. comparing MACs)?",
        .options = {
            "Standard strcmp() function.",
            "Constant-time memory comparison that does not short-circuit on the first mismatch.",
            "Multithreading with sleep() calls.",
            "Using larger prime numbers."
        },
        .correct_option = 2,
        .explanation = "Constant-time comparisons iterate through all bytes unconditionally, preventing attackers from measuring early return timing differences."
    },
    {
        .question = "What mathematical problem provides the security foundation for Diffie-Hellman Key Exchange?",
        .options = {
            "Traveling Salesperson Problem",
            "Discrete Logarithm Problem (DLP) over finite fields",
            "Matrix Inversion",
            "Sorting Complexity"
        },
        .correct_option = 2,
        .explanation = "While computing g^a mod p is fast, computing the exponent 'a' given only g, p, and (g^a mod p) is computationally intractable for large primes."
    },
    {
        .question = "How many total rounds does ChaCha20 execute per 64-byte block?",
        .options = {
            "10 double-rounds (total 20 rounds: 10 column rounds and 10 diagonal rounds)",
            "128 rounds",
            "1 round",
            "64 rounds"
        },
        .correct_option = 1,
        .explanation = "ChaCha20 performs 10 iterations of two rounds each (column & diagonal quarter-rounds), totaling 20 rounds."
    }
};

void run_crypto_quiz(void) {
    clear_screen();
    print_crypto_header("Cryptographic Knowledge & Security Quiz");

    size_t total = ARRAY_SIZE(g_crypto_quiz);
    int score = 0;

    for (size_t i = 0; i < total; i++) {
        CryptoQuizItem *q = &g_crypto_quiz[i];
        printf("%sQuestion %zu of %zu:%s\n", COLOR_BOLD, i + 1, total, COLOR_RESET);
        printf("%s\n\n", q->question);

        for (int opt = 0; opt < 4; opt++) {
            printf("  [%d] %s\n", opt + 1, q->options[opt]);
        }

        int answer = 0;
        printf("\n%sYour answer (1-4): %s", COLOR_YELLOW, COLOR_RESET);
        while (scanf("%d", &answer) != 1 || answer < 1 || answer > 4) {
            while (getchar() != '\n');
            printf("%sPlease enter a valid choice (1-4): %s", COLOR_RED, COLOR_RESET);
        }
        while (getchar() != '\n');

        if (answer == q->correct_option) {
            printf("\n%s[CORRECT!]%s Well done!\n", COLOR_GREEN, COLOR_RESET);
            score++;
        } else {
            printf("\n%s[INCORRECT]%s Correct was [%d] %s\n", 
                   COLOR_RED, COLOR_RESET, q->correct_option, q->options[q->correct_option - 1]);
        }
        printf("%sExplanation:%s %s\n", COLOR_CYAN, COLOR_RESET, q->explanation);
        printf("------------------------------------------------------------\n\n");
    }

    printf("%s================ Quiz Results ===============%s\n", COLOR_BOLD, COLOR_RESET);
    printf("Your Final Score: %s%d / %zu%s\n", 
           (score >= 4) ? COLOR_GREEN : COLOR_YELLOW, score, total, COLOR_RESET);

    if (score == (int)total) {
        printf("%sOutstanding! You have mastered Intermediate Cryptography concepts!%s\n", COLOR_GREEN, COLOR_RESET);
    }
    press_enter_to_continue();
}
