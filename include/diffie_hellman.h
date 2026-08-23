#ifndef DIFFIE_HELLMAN_H
#define DIFFIE_HELLMAN_H

#include "crypto_common.h"

uint64_t mod_exp(uint64_t base, uint64_t exp, uint64_t mod);
void run_diffie_hellman_simulation(void);

#endif /* DIFFIE_HELLMAN_H */
