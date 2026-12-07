/* Research-only adapter: retain the locked liboqs RNG and SHA3 backend. */
#include <oqs/oqs.h>
void randombytes(unsigned char *out, unsigned long long n) {
    OQS_randombytes(out, (size_t)n);
}
