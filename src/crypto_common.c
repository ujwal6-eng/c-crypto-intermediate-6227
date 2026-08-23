#include "../include/crypto_common.h"

int const_time_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *ua = (const uint8_t*)a;
    const uint8_t *ub = (const uint8_t*)b;
    uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= (ua[i] ^ ub[i]);
    }
    return (result != 0);
}

void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
}

void bytes_to_hex_str(const uint8_t *data, size_t len, char *out_hex) {
    static const char hex_chars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out_hex[i * 2]     = hex_chars[(data[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex_chars[data[i] & 0x0F];
    }
    out_hex[len * 2] = '\0';
}

static int hex_char_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

size_t hex_str_to_bytes(const char *hex, uint8_t *out_bytes, size_t max_out) {
    size_t len = strlen(hex);
    if (len % 2 != 0) return 0;
    size_t byte_count = len / 2;
    if (byte_count > max_out) byte_count = max_out;
    for (size_t i = 0; i < byte_count; i++) {
        int h1 = hex_char_val(hex[i * 2]);
        int h2 = hex_char_val(hex[i * 2 + 1]);
        if (h1 < 0 || h2 < 0) return 0;
        out_bytes[i] = (uint8_t)((h1 << 4) | h2);
    }
    return byte_count;
}

void clear_screen(void) {
#ifdef _WIN32
    system("cls");
#else
    printf("\033[H\033[J");
#endif
}

void press_enter_to_continue(void) {
    printf("\n%s[Press Enter to continue...]%s", COLOR_YELLOW, COLOR_RESET);
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

void print_crypto_header(const char *title) {
    printf("\n%s==============================================================%s\n", COLOR_CYAN, COLOR_RESET);
    printf("   %s%s%s%s\n", COLOR_BOLD, COLOR_WHITE, title, COLOR_RESET);
    printf("%s==============================================================%s\n\n", COLOR_CYAN, COLOR_RESET);
}
