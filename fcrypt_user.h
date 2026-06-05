#ifndef FCRYPT_USER_H
#define FCRYPT_USER_H

#include <stdint.h>

typedef int (*fcrypt_plaintext_check_fn)(const uint8_t block[8]);

void fcrypt_init(void);
int fcrypt_selftest(void);
int fcrypt_find_key(const uint8_t ciphertext[8],
		uint64_t max_iters,
		fcrypt_plaintext_check_fn check,
		uint8_t key_out[8],
		uint8_t plaintext_out[8],
		uint64_t seed_init,
		const char *label);

#endif
