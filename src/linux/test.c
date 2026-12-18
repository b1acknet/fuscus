// SPDX-License-Identifier: GPL-3.0-or-later
#define TEST
#include "format.c"
#include <assert.h>
#include "large-fat.h"
int main(void)
{
    for (unsigned sector=512;sector<=4096;sector*=8) {
        FILE *image=tmpfile();
        assert(image);
        int target=fileno(image);
        assert(!ftruncate(target,131072LL*sector));
        assert(!largeFat32(target,131072,0,sector,65536,"TEST",cancelled));
        assert(largeFat32(target,131072,2048,sector,sector,"TEST",cancelled));
        unsigned char primary[8192],backup[8192];
        assert(pread(target,primary,2*sector,0)==2*sector);
        assert(pread(target,backup,2*sector,6*sector)==2*sector);
        assert(!memcmp(primary,backup,2*sector) && primary[13]==1 && primary[16]==2);
        fclose(image);
    }
    HASH_CONTEXT h;
    sha256_init(&h);
    sha256_write(&h,(const uint8_t*)"abc",3);
    sha256_final(&h);
    assert(!memcmp(h.buf,"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad",32));
    Disk disk={.size=8589934592ULL,.seq=42,.sector=4096};
    char identity[64];
    diskIdentity(&disk,identity);
    assert(!strcmp(identity,"42:8589934592:4096"));
    disk.sector=512;
    diskIdentity(&disk,identity);
    assert(!strcmp(identity,"42:8589934592:512"));
    assert(!inspect("sda1",&disk) && !inspect("../../dev/sda",&disk));
    int input[2];
    assert(pipe(input)==0);
    const char commands[]="quick check 4TLC\r\nwrite\0extra\n";
    assert(write(input[1],commands,sizeof commands)==sizeof commands);
    close(input[1]);
    int savedInput=dup(STDIN_FILENO);
    assert(dup2(input[0],STDIN_FILENO)==STDIN_FILENO);
    close(input[0]);
    char command[32];
    assert(readCommand(command,sizeof command)>0 && !strcmp(command,"quick check 4TLC"));
    assert(readCommand(command,sizeof command)<0);
    if (savedInput>=0) {
        assert(dup2(savedInput,STDIN_FILENO)==STDIN_FILENO);
        close(savedInput);
    }
    FILE *a=tmpfile(), *b=tmpfile();
    assert(a && b);
    int src=fileno(a), dst=fileno(b);
    assert(pwrite(src,"abc",3,BLOCK)==3);
    assert(transfer(src,dst,0,512,512,0)==2);
    assert(transfer(src,dst,513,512,512,0)==2);
    assert(transfer(src,dst,BLOCK+4,BLOCK+512,512,0)==3);
    assert(transfer(src,dst,BLOCK+3,BLOCK+512,512,0)==0);
    assert(pread(dst,buf,512,BLOCK)==512 && !memcmp(buf,"abc",3));
    for (int i=3;i<512;i++) assert(!buf[i]);
    assert(transfer(src,dst,BLOCK+3,BLOCK+512,4096,0)==2);
    assert(transfer(src,dst,BLOCK+3,BLOCK+4096,4096,0)==0);
    assert(pread(dst,buf,4096,BLOCK)==4096 && !memcmp(buf,"abc",3));
    for (int i=3;i<4096;i++) assert(!buf[i]);
    for (int fast=0;fast<=1;fast++) {
        assert(pwrite(dst,"abc",3,BLOCK)==3);
        assert(zeroVolume(dst,BLOCK+4096,fast,NULL)==0);
        assert(pread(dst,buf,4096,BLOCK)==4096);
        for (int i=0;i<4096;i++) assert(!buf[i]);
    }
    pattern(4096,8192,0x55,1,4096);
    u64 first,second;
    memcpy(&first,buf,sizeof first);
    memcpy(&second,buf+4096,sizeof second);
    assert(first==4096 && second==8192 && buf[512]==0x55);
    assert(surface(dst,BLOCK+512,profileFor("2"))==0);
    assert(pread(dst,buf,1,BLOCK)==1 && buf[0]==0xaa);
    assert(surface(dst,1024,profileFor("1"))==0);
    assert(pread(dst,buf,1024,0)==1024 && buf[10]==0x55 && memcmp(buf,buf+512,8));
    assert(surface(dst,512,profileFor("4SLC"))==0);
    assert(pread(dst,buf,1,0)==1 && buf[0]==0xaa);
    assert(surface(dst,512,profileFor("4MLC"))==0);
    assert(pread(dst,buf,1,0)==1 && buf[0]==0xcc);
    assert(surface(dst,512,profileFor("4TLC"))==0);
    assert(pread(dst,buf,3,0)==3 && !memcmp(buf,"\xe3\x8e\x38",3));
    assert(ftruncate(src,4*BLOCK)==0 && ftruncate(dst,4*BLOCK)==0);
    assert(pwrite(dst,"xyz",3,2*BLOCK)==3);
    assert(transfer(src,dst,4*BLOCK,4*BLOCK,512,1)==0);
    assert(pread(dst,buf,3,2*BLOCK)==3 && !memcmp(buf,"xyz",3));
    assert(transfer(src,dst,4*BLOCK,4*BLOCK,512,0)==0);
    assert(pread(dst,buf,3,2*BLOCK)==3 && !memcmp(buf,"\0\0\0",3));
    char path[]="/tmp/fuscus-test-XXXXXX";
    int prepared=mkstemp(path);
    assert(prepared>=0 && write(prepared,"image",5)==5);
    close(prepared);
    assert(writePrepared("check 1",path,dst,512,512)==9);
    assert(writePrepared("quick check 5",path,dst,512,512)==9);
    assert(writePrepared("quick check 2",path,dst,512,512)==0);
    assert(pread(dst,buf,5,0)==5 && !memcmp(buf,"image",5));
    assert(writePrepared("quick check 4TLC",path,dst,512,512)==0);
    assert(writePrepared("write check 1",path,dst,512,512)==0);
    assert(pread(dst,buf,5,0)==5 && !memcmp(buf,"image",5));
    int channel[2], savedOutput=dup(STDOUT_FILENO);
    assert(savedOutput>=0 && pipe(channel)==0);
    close(channel[0]);
    assert(dup2(channel[1],STDOUT_FILENO)==STDOUT_FILENO);
    close(channel[1]);
    assert(transfer(src,dst,512,512,512,0)==9);
    assert(surface(dst,512,profileFor("1"))==9);
    assert(dup2(savedOutput,STDOUT_FILENO)==STDOUT_FILENO);
    close(savedOutput);
    assert(pread(dst,buf,5,0)==5 && !memcmp(buf,"image",5));
    assert(unlink(path)==0);
    fclose(a);
    fclose(b);
}
