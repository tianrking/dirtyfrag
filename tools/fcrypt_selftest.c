#include "fcrypt_user.h"

#include <stdio.h>

int main(void)
{
	if (fcrypt_selftest() != 0) {
		fputs("fcrypt self-test: failed\n", stderr);
		return 1;
	}

	puts("fcrypt self-test: ok");
	return 0;
}
