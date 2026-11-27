#include "defender_physical_gpu_provider.h"
#include <stdio.h>
int main(void){printf("physical_gpu_abi=%u provider_bytes=%zu\n",DEFENDER_PHYSICAL_GPU_PROVIDER_ABI,sizeof(defender_physical_gpu_provider_v1));return sizeof(defender_physical_gpu_provider_v1)<144;}
