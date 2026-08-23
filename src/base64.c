#include "../include/base64.h"

static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_encoded_size(size_t in_len) {
    return ((in_len + 2) / 3) * 4 + 1;
}

size_t base64_decoded_size(const char *in) {
    size_t len = strlen(in);
    if (len == 0) return 0;
    size_t size = (len / 4) * 3;
    if (len >= 1 && in[len - 1] == '=') size--;
    if (len >= 2 && in[len - 2] == '=') size--;
    return size;
}

bool base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_max) {
    size_t needed = base64_encoded_size(in_len);
    if (out_max < needed) return false;

    size_t out_idx = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t octet_a = in[i];
        uint32_t octet_b = (i + 1 < in_len) ? in[i + 1] : 0;
        uint32_t octet_c = (i + 2 < in_len) ? in[i + 2] : 0;

        uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;

        out[out_idx++] = b64_table[(triple >> 18) & 0x3F];
        out[out_idx++] = b64_table[(triple >> 12) & 0x3F];
        out[out_idx++] = (i + 1 < in_len) ? b64_table[(triple >> 6) & 0x3F] : '=';
        out[out_idx++] = (i + 2 < in_len) ? b64_table[triple & 0x3F] : '=';
    }
    out[out_idx] = '\0';
    return true;
}

static int b64_char_to_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool base64_decode(const char *in, uint8_t *out, size_t *out_len) {
    size_t in_len = strlen(in);
    if (in_len % 4 != 0) return false;

    size_t decoded_len = base64_decoded_size(in);
    size_t out_idx = 0;

    for (size_t i = 0; i < in_len; i += 4) {
        int v0 = b64_char_to_val(in[i]);
        int v1 = b64_char_to_val(in[i + 1]);
        int v2 = (in[i + 2] == '=') ? 0 : b64_char_to_val(in[i + 2]);
        int v3 = (in[i + 3] == '=') ? 0 : b64_char_to_val(in[i + 3]);

        if (v0 < 0 || v1 < 0 || (in[i + 2] != '=' && v2 < 0) || (in[i + 3] != '=' && v3 < 0)) {
            return false;
        }

        uint32_t triple = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6) | (uint32_t)v3;

        if (out_idx < decoded_len) out[out_idx++] = (uint8_t)((triple >> 16) & 0xFF);
        if (in[i + 2] != '=' && out_idx < decoded_len) out[out_idx++] = (uint8_t)((triple >> 8) & 0xFF);
        if (in[i + 3] != '=' && out_idx < decoded_len) out[out_idx++] = (uint8_t)(triple & 0xFF);
    }

    if (out_len) *out_len = out_idx;
    return true;
}
