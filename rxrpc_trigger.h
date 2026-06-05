#ifndef RXRPC_TRIGGER_H
#define RXRPC_TRIGGER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

int rxrpc_trigger_decrypt_at(int target_fd,
		off_t splice_off,
		size_t splice_len,
		const uint8_t session_key[8]);

#endif
