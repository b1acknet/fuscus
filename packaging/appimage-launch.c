// SPDX-License-Identifier: GPL-3.0-or-later
// Keep the upstream Type 2 runtime intact. It reads the outer ELF and
// SquashFS via TARGET_APPIMAGE, just as when invoked as a standalone tool.
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

__asm__(".pushsection .rodata\n"
        "runtime_start:\n.incbin \"runtime.bin\"\nruntime_end:\n.popsection");
extern const unsigned char runtime_start[],runtime_end[];

int main(int argc,char **argv)
{
    char path[PATH_MAX];
    ssize_t n=readlink("/proc/self/exe",path,sizeof(path)-1);
    if (n<0 || n==sizeof(path)-1) {
        fputs("Fuscus: cannot locate AppImage\n",stderr);
        return 1;
    }
    path[n]=0;
    if (setenv("TARGET_APPIMAGE",path,1)) goto fail;
    if (argc>1 && !strncmp(argv[1],"--appimage-",11)) {
        if (unsetenv("APPIMAGE_EXTRACT_AND_RUN")) goto fail;
    } else if (setenv("APPIMAGE_EXTRACT_AND_RUN","1",1)) goto fail;
    int fd=memfd_create("AppImage-runtime",MFD_CLOEXEC);
    if (fd<0) goto fail;
    size_t size=runtime_end-runtime_start;
    for (size_t pos=0;pos<size;) {
        n=write(fd,runtime_start+pos,size-pos);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) goto fail;
        pos+=n;
    }
    fexecve(fd,argv,environ);
fail:
    perror("Fuscus AppImage");
    return 1;
}
