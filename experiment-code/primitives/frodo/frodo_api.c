#include <oqs/oqs.h>
extern int crypto_kem_keypair_Frodo640(unsigned char *,unsigned char *);
extern int crypto_kem_enc_Frodo640(unsigned char *,unsigned char *,const unsigned char *);
extern int crypto_kem_dec_Frodo640(unsigned char *,const unsigned char *,const unsigned char *);
int ntru_keypair(unsigned char *pk,unsigned char *sk) { return crypto_kem_keypair_Frodo640(pk,sk); }
int ntru_enc(unsigned char *ct,unsigned char *ss,const unsigned char *pk) { return crypto_kem_enc_Frodo640(ct,ss,pk); }
int ntru_dec(unsigned char *ss,const unsigned char *ct,const unsigned char *sk) { return crypto_kem_dec_Frodo640(ss,ct,sk); }
int randombytes(unsigned char *out,unsigned long long n) { OQS_randombytes(out,(size_t)n);return 0; }
