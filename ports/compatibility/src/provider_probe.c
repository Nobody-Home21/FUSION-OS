#include "defender_compat_provider.h"
#include <stdio.h>
int main(void){
 printf("compat_abi=%u provider_bytes=%zu validate_offset=%zu\n", DEFENDER_COMPAT_ABI,
  sizeof(defender_compat_provider_v2), offsetof(defender_compat_provider_v2, validate_image));
 return sizeof(defender_compat_provider_v2)!=72;
}
