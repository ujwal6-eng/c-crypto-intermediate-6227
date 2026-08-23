#include "../include/crypto_cli.h"
#include "../include/sha256.h"
#include "../include/hmac_sha256.h"
#include "../include/aes.h"
#include "../include/chacha20.h"
#include "../include/diffie_hellman.h"
#include "../include/rsa_demo.h"
#include "../include/base64.h"
#include "../include/crypto_quiz.h"

void display_crypto_banner(void) {
    printf("%s", COLOR_CYAN);
    printf("  ==============================================================\n");
    printf("    ____                _             ____        _ _       \n");
    printf("   / ___|_ __ _   _ _ __ | |_ ___      / ___| _   _(_) |_ ___ \n");
    printf("  | |   | '__| | | | '_ \\| __/ _ \\ ____\\___ \\| | | | | __/ _ \\\n");
    printf("  | |___| |  | |_| | |_) | || (_) |_____|__) | |_| | | ||  __/\n");
    printf("   \\____|_|   \\__, | .__/ \\__\\___/     |____/ \\__,_|_|\\__\\___|\n");
    printf("              |___/|_|                                        \n");
    printf("       --- Intermediate Cryptography & Security Suite ---     \n");
    printf("  ==============================================================\n");
    printf("%s", COLOR_RESET);
}

static void tool_hash_generator(void) {
    clear_screen();
    print_crypto_header("SHA-256 & HMAC-SHA256 Tool");
    char input[256];
    printf("Enter string message to hash: ");
    if (!fgets(input, sizeof(input), stdin)) return;
    input[strcspn(input, "\r\n")] = '\0';

    char hash_hex[65];
    sha256_hash_string(input, hash_hex);
    printf("\n%sSHA-256 Digest:%s %s%s%s\n", COLOR_BOLD, COLOR_GREEN, hash_hex, COLOR_RESET, COLOR_RESET);

    char key[128];
    printf("\nEnter secret key for HMAC: ");
    if (!fgets(key, sizeof(key), stdin)) return;
    key[strcspn(key, "\r\n")] = '\0';

    char hmac_hex[65];
    hmac_sha256_hex(key, input, hmac_hex);
    printf("%sHMAC-SHA256 Digest:%s %s%s%s\n", COLOR_BOLD, COLOR_MAGENTA, hmac_hex, COLOR_RESET, COLOR_RESET);

    press_enter_to_continue();
}

static void tool_aes_cbc_demo(void) {
    clear_screen();
    print_crypto_header("AES-128 CBC Encryption & Decryption Lab");

    const uint8_t key[16] = { '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
    const uint8_t iv[16]  = { '1','2','3','4','5','6','7','8','9','0','a','b','c','d','e','f' };
    const char *plaintext_str = "Intermediate C Cryptography: Secure Systems Engineering!";

    printf("Secret Key (128-bit): %s%.16s%s\n", COLOR_CYAN, (const char*)key, COLOR_RESET);
    printf("Init Vector (IV):     %s%.16s%s\n", COLOR_CYAN, (const char*)iv, COLOR_RESET);
    printf("Plaintext:            %s\"%s\"%s (Len: %zu bytes)\n\n", 
           COLOR_BOLD, plaintext_str, COLOR_RESET, strlen(plaintext_str));

    uint8_t ciphertext[128];
    size_t ct_len = aes128_cbc_encrypt((const uint8_t*)plaintext_str, strlen(plaintext_str), key, iv, ciphertext);

    printf("%sEncrypted Ciphertext (Hex):%s\n  ", COLOR_YELLOW, COLOR_RESET);
    print_hex(ciphertext, ct_len);
    printf(" (%zu bytes padded with PKCS#7)\n\n", ct_len);

    uint8_t decrypted[128];
    size_t pt_len = 0;
    if (aes128_cbc_decrypt(ciphertext, ct_len, key, iv, decrypted, &pt_len)) {
        decrypted[pt_len] = '\0';
        printf("%sDecrypted Plaintext:%s\n  %s\"%s\"%s (Len: %zu bytes)\n", 
               COLOR_GREEN, COLOR_RESET, COLOR_BOLD, (char*)decrypted, COLOR_RESET, pt_len);
    } else {
        printf("%sDecryption failed or invalid PKCS#7 padding!%s\n", COLOR_RED, COLOR_RESET);
    }

    press_enter_to_continue();
}

static void tool_chacha20_demo(void) {
    clear_screen();
    print_crypto_header("ChaCha20 Stream Cipher Lab");

    uint8_t key[32] = {
        '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f',
        '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
    };
    uint8_t nonce[12] = { 'u','n','i','q','u','e','-','n','o','n','c','e' };
    const char *msg = "ChaCha20: High-speed, timing-resistant stream cipher designed by Daniel J. Bernstein!";

    printf("Original Text:  \"%s\"\n", msg);

    ChaCha20_CTX ctx_enc;
    chacha20_init(&ctx_enc, key, nonce, 1);

    size_t len = strlen(msg);
    uint8_t *ciphertext = (uint8_t*)malloc(len);
    chacha20_crypt(&ctx_enc, (const uint8_t*)msg, ciphertext, len);

    printf("Ciphertext Hex: %s", COLOR_YELLOW);
    print_hex(ciphertext, len);
    printf("%s\n", COLOR_RESET);

    ChaCha20_CTX ctx_dec;
    chacha20_init(&ctx_dec, key, nonce, 1);
    uint8_t *decrypted = (uint8_t*)malloc(len + 1);
    chacha20_crypt(&ctx_dec, ciphertext, decrypted, len);
    decrypted[len] = '\0';

    printf("Decrypted Text: %s\"%s\"%s\n", COLOR_GREEN, (char*)decrypted, COLOR_RESET);

    free(ciphertext);
    free(decrypted);
    press_enter_to_continue();
}

static void tool_base64_converter(void) {
    clear_screen();
    print_crypto_header("Base64 Encoding & Decoding Workbench");

    char input[256];
    printf("Enter string to Base64 encode: ");
    if (!fgets(input, sizeof(input), stdin)) return;
    input[strcspn(input, "\r\n")] = '\0';

    char b64_out[512];
    if (base64_encode((const uint8_t*)input, strlen(input), b64_out, sizeof(b64_out))) {
        printf("\n%sBase64 Encoded:%s %s%s%s\n", COLOR_BOLD, COLOR_GREEN, b64_out, COLOR_RESET, COLOR_RESET);
    }

    uint8_t decoded_bytes[512];
    size_t dec_len = 0;
    if (base64_decode(b64_out, decoded_bytes, &dec_len)) {
        decoded_bytes[dec_len] = '\0';
        printf("%sDecoded String:%s %s%s%s\n", COLOR_BOLD, COLOR_RESET, COLOR_GREEN, (char*)decoded_bytes, COLOR_RESET);
    }

    press_enter_to_continue();
}

void run_crypto_dashboard(void) {
    int choice = 0;
    while (1) {
        clear_screen();
        display_crypto_banner();
        printf("\n%sInteractive Cryptography Modules:%s\n\n", COLOR_BOLD, COLOR_RESET);
        printf("  %s[1]%s SHA-256 & HMAC-SHA256 Generator\n", COLOR_GREEN, COLOR_RESET);
        printf("  %s[2]%s AES-128 Block Cipher (CBC Mode + PKCS#7)\n", COLOR_GREEN, COLOR_RESET);
        printf("  %s[3]%s ChaCha20 Stream Cipher (RFC 8439)\n", COLOR_GREEN, COLOR_RESET);
        printf("  %s[4]%s Diffie-Hellman Key Exchange (DHKE) Simulator\n", COLOR_GREEN, COLOR_RESET);
        printf("  %s[5]%s RSA Asymmetric Key Generation & Math Lab\n", COLOR_GREEN, COLOR_RESET);
        printf("  %s[6]%s Base64 Serialization & Hex Encoding Tools\n", COLOR_GREEN, COLOR_RESET);
        printf("  %s[7]%s Cryptography & Security Knowledge Quiz\n", COLOR_YELLOW, COLOR_RESET);
        printf("  %s[0]%s Exit Application\n\n", COLOR_RED, COLOR_RESET);

        printf("%sEnter selection (0-7): %s", COLOR_CYAN, COLOR_RESET);
        if (scanf("%d", &choice) != 1) {
            while (getchar() != '\n');
            continue;
        }
        while (getchar() != '\n');

        if (choice == 0) {
            printf("\n%sExiting Cryptography Suite. Stay secure!%s\n\n", COLOR_GREEN, COLOR_RESET);
            break;
        }

        switch (choice) {
            case 1: tool_hash_generator(); break;
            case 2: tool_aes_cbc_demo(); break;
            case 3: tool_chacha20_demo(); break;
            case 4: run_diffie_hellman_simulation(); break;
            case 5: run_rsa_demo(); break;
            case 6: tool_base64_converter(); break;
            case 7: run_crypto_quiz(); break;
            default:
                printf("%sInvalid selection!%s\n", COLOR_RED, COLOR_RESET);
                press_enter_to_continue();
        }
    }
}
