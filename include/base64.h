#ifndef BASE64_H
#define BASE64_H

#include "crypto_common.h"

size_t base64_encoded_size(size_t in_len);
size_t base64_decoded_size(const char *in);
bool base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_max);
bool base64_decode(const char *in, uint8_t *out, size_t *out_len);

#endif /* BASE64_H */
