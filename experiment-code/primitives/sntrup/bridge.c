/* Research-only adapter: retain the locked liboqs RNG. Matched extension
 * backends use the same archived scalar SHA3 source, not liboqs's hidden API. */
#include <oqs/oqs.h>
void randombytes(unsigned char *out, unsigned long long n) {
    OQS_randombytes(out, (size_t)n);
}
