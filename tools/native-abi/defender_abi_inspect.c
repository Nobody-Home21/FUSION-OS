#include "defender_abi_dependencies.h"
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv) {
    if(argc!=2) {fprintf(stderr,"usage: defender_abi_inspect EXECUTABLE\n");return 2;}
    FILE *fp=fopen(argv[1],"rb");
    if(!fp) {perror("open");return 2;}
    if(fseek(fp,0,SEEK_END) || ftell(fp)<0) {fclose(fp);return 2;}
    long length=ftell(fp);
    if(length<0 || length>128L*1024*1024 || fseek(fp,0,SEEK_SET)) {fclose(fp);return 2;}
    unsigned char *buf=malloc(length?(size_t)length:1);
    if(!buf || fread(buf,1,(size_t)length,fp)!=(size_t)length) {fclose(fp);free(buf);return 2;}
    fclose(fp);
    struct defender_abi_inventory *out=malloc(sizeof(*out));
    if(!out) {free(buf);return 2;}
    int valid=defender_abi_inventory_image(buf,(size_t)length,out);
    printf("{\"format\":%u,\"machine\":%u,\"dynamic\":%s,\"error\":%u,\"dependencies\":[",
        out->format,out->machine,out->dynamic?"true":"false",out->error);
    for(uint32_t i=0;i<out->dependency_count;i++) {
        if(i) printf(",");
        putchar('"');
        for(const char *s=out->dependencies[i].name;*s;s++) {
            if(*s=='"' || *s=='\\') putchar('\\');
            putchar(*s);
        }
        putchar('"');
    }
    puts("]}");
    free(out);free(buf);
    return valid?0:1;
}
