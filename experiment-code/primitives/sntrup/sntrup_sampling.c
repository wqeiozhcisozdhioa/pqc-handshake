/* Match the locked OpenSSH/liboqs sampling RNG granularity. The original
 * candidate requests four bytes 761 times per polynomial; both versions
 * sample the same distribution, but that wrapper overhead is not NEON cost.
 * Source formulas retained from the CC0 NTRU_Prime poly_rand.c. */
#include "params.h"
#include "poly_type.h"
#include "crypto_sort.h"
#include "randombytes.h"
#include "poly_rand.h"
void Short_fromlist(small *out,const uint32 *in) {
    uint32 L[p];
    int i;
    for(i=0;i<w;i++) L[i]=in[i]&(uint32)-2;
    for(i=w;i<p;i++) L[i]=(in[i]&(uint32)-3)|1;
    crypto_sort_uint32(L,p);
    for(i=0;i<p;i++) out[i]=(L[i]&3)-1;
}
uint32 urandom32(void) {
    unsigned char c[4];randombytes(c,4);
    return (uint32)c[0]+((uint32)c[1]<<8)+((uint32)c[2]<<16)+((uint32)c[3]<<24);
}
void Short_random(small *out) {
    uint32 L[p];randombytes((unsigned char *)L,sizeof(L));Short_fromlist(out,L);
}
void Small_random(small *out) {
    uint32 L[p];randombytes((unsigned char *)L,sizeof(L));
    for(int i=0;i<p;i++) out[i]=(((L[i]&0x3fffffff)*3)>>30)-1;
}
