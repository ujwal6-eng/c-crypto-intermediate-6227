#ifndef CRYPTO_COMMON_H
#define CRYPTO_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

/* Terminal ANSI Colors */
#define COLOR_RESET   "\033[0m"
#define COLOR_BOLD    "\033[1m"
#define COLOR_RED     "\033[1;31m"
#define COLOR_GREEN   "\033[1;32m"
#define COLOR_YELLOW  "\033[1;33m"
#define COLOR_BLUE    "\033[1;34m"
#define COLOR_MAGENTA "\033[1;35m"
#define COLOR_CYAN    "\033[1;36m"
#define COLOR_WHITE   "\033[1;37m"

#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

/* Constant-time memory comparison to prevent timing attacks */
int const_time_memcmp(const void *a, const void *b, size_t len);

/* Hex printing & conversion */
void print_hex(const uint8_t *data, size_t len);
void bytes_to_hex_str(const uint8_t *data, size_t len, char *out_hex);
size_t hex_str_to_bytes(const char *hex, uint8_t *out_bytes, size_t max_out);

/* UI Helpers */
void clear_screen(void);
void press_enter_to_continue(void);
void print_crypto_header(const char *title);

#endif /* CRYPTO_COMMON_H */
