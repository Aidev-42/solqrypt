#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#ifdef SQ_SERIAL
#define MLD_CONFIG_SERIAL_FIPS202_ONLY
#else
#define MLD_CONFIG_REDUCE_RAM
#endif
#define MLD_CONFIG_NAMESPACE_PREFIX sq
#include "mldsa_native.c"
int low_verify(const unsigned char *pk,const unsigned char *m,const unsigned char *sig){
 return sq_verify(sig,m,162,0,0,pk);
}
