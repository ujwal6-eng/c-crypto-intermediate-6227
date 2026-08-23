CC ?= clang
CFLAGS = -Wall -Wextra -O2 -Iinclude

SRCS = src/main.c src/crypto_common.c src/sha256.c src/hmac_sha256.c src/aes.c src/chacha20.c src/diffie_hellman.c src/rsa_demo.c src/base64.c src/crypto_quiz.c src/crypto_cli.c
TEST_SRCS = tests/test_crypto_suite.c src/crypto_common.c src/sha256.c src/hmac_sha256.c src/aes.c src/chacha20.c src/diffie_hellman.c src/rsa_demo.c src/base64.c

all: bin/c_crypto bin/test_crypto

bin/c_crypto: $(SRCS)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(SRCS) -o bin/c_crypto

bin/test_crypto: $(TEST_SRCS)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(TEST_SRCS) -o bin/test_crypto

test: bin/test_crypto
	./bin/test_crypto

clean:
	rm -rf bin

.PHONY: all test clean
