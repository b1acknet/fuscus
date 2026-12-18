// SPDX-License-Identifier: GPL-3.0-or-later
// The guest receives only the confirmed USB, a read-only WinPE disk, and
// the source ISO. QEMU opens all user paths after irrevocably dropping root.
#include <time.h>

static int portableBootFile(int root,const char *path)
{
    struct stat st;
    return !fstatat(root,path,&st,AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode) && st.st_size>0;
}

static int directPortable(const Disk *disk,int fd,const char *workspace,const char *command)
{
    char profileName[12], token[33], scheme[5], arch[6];
    int used=0;
    if (sscanf(command,"%11s %32[0123456789abcdef] %4s %5s%n",profileName,token,scheme,arch,&used)!=4 ||
        strlen(token)!=32 || command[used] || (strcmp(scheme,"mbr") && strcmp(scheme,"gpt") && strcmp(scheme,"bios"))) { close(fd); return 2; }
    const int bios=strcmp(scheme,"gpt")!=0;
    const int biosOnly=!strcmp(scheme,"bios");
    const int arm64=!strcmp(arch,"arm64");
    const int ia32=!strcmp(arch,"x86");
    const int fourK=disk->sector==4096;
    if ((!arm64 && !ia32 && strcmp(arch,"amd64")) || (arm64 && bios)) { close(fd); return 2; }
    if (bios && disk->size/512>0x100000000ULL) { close(fd); return 2; }
    const char *uidText=getenv("PKEXEC_UID");
    if (!uidText || !*uidText || strlen(uidText)>10 ||
        uidText[strspn(uidText,"0123456789")] || (disk->sector!=512 && (!fourK || bios)) ||
        disk->size<32ULL*1024*1024*1024) { close(fd); return 2; }
    unsigned long value=strtoul(uidText,NULL,10);
    struct passwd *user=(uid_t)value==value?getpwuid((uid_t)value):NULL;
    if (!user || !user->pw_uid || !sameDisk(disk) || cancelled()) { close(fd); return 2; }
    if (strcmp(profileName,"-")) {
        const SurfaceProfile *profile=profileFor(profileName);
        int result=profile?surfaceWithTags(fd,disk->size,profile,profileName[0]!='~'):2;
        if (result) { close(fd); return result; }
    }
    if (!sameDisk(disk) || cancelled()) { close(fd); return cancelled()?9:7; }
    pid_t vm=fork();
    if (!vm) {
        if (initgroups(user->pw_name,user->pw_gid) || setgid(user->pw_gid) ||
            setuid(user->pw_uid) || chdir(workspace) ||
            dup2(2,1)<0 || (fd!=3 && dup2(fd,3)<0) || fcntl(3,F_SETFD,0)<0) _exit(125);
        // IDE exposes 512-byte logical sectors. NVMe preserves the 4Kn layout.
        char *const nvme="nvme-ns,bus=target-nvme,drive=target,nsid=1,logical_block_size=4096,physical_block_size=4096";
        char *const args[]={"qemu-system-x86_64","-machine","q35","-accel","tcg",
            "-cpu","max","-m","2400","-smp","2","-nic","none","-display","none",
            "-monitor","none","-serial","none","-no-reboot",
            "-sandbox","on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-drive",ia32?"if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF32_CODE_4M.fd":
                "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive","if=pflash,format=raw,file=vars.fd",
            "-add-fd","fd=3,set=1",
            "-drive","file=/dev/fdset/1,if=none,id=target,format=raw,cache=writeback",
            "-device",fourK?"nvme,id=target-nvme,serial=FUSCUS":"ide-hd,bus=ide.0,drive=target",
            "-drive","file=source.iso,format=raw,media=cdrom,if=ide,index=2,readonly=on",
            "-device","qemu-xhci","-drive","id=pe,if=none,file=bootdisk.img,format=raw,readonly=on",
            "-device","usb-storage,drive=pe,bootindex=1",
            fourK?"-device":NULL,nvme,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LC_ALL=C",NULL};
        char *const armArgs[]={"qemu-system-aarch64","-machine","virt,acpi=on","-accel","tcg",
            "-cpu","cortex-a72","-m","4096","-smp","2","-nic","none","-display","none",
            "-monitor","none","-serial","none","-no-reboot",
            "-sandbox","on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-drive","if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd",
            "-drive","if=pflash,format=raw,file=vars.fd",
            "-add-fd","fd=3,set=1",
            "-device","ich9-ahci,id=sata",
            "-drive","file=/dev/fdset/1,if=none,id=target,format=raw,cache=writeback",
            "-device",fourK?"nvme,id=target-nvme,serial=FUSCUS":"ide-hd,bus=sata.0,drive=target",
            "-drive","file=source.iso,if=none,id=source,format=raw,media=cdrom,readonly=on",
            "-device","ide-cd,bus=sata.1,drive=source",
            "-device","qemu-xhci","-drive","id=pe,if=none,file=bootdisk.img,format=raw,readonly=on",
            "-device","usb-storage,drive=pe,bootindex=1",
            fourK?"-device":NULL,nvme,NULL};
        char *const biosArgs[]={"qemu-system-x86_64","-machine","q35","-accel","tcg",
            "-cpu","max","-m","2400","-smp","2","-nic","none","-display","none",
            "-monitor","none","-serial","none","-no-reboot","-boot","strict=on",
            "-sandbox","on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-add-fd","fd=3,set=1","-drive","file=/dev/fdset/1,format=raw,if=ide,index=0,cache=writeback",
            "-drive","file=winpe-bios.iso,if=none,id=pe,format=raw,media=cdrom,readonly=on",
            "-device","ide-cd,bus=ide.1,drive=pe,bootindex=1",
            "-drive","file=source.iso,if=none,id=source,format=raw,media=cdrom,readonly=on",
            "-device","ide-cd,bus=ide.2,drive=source",NULL};
        if (biosOnly) execve("/usr/bin/qemu-system-x86_64",biosArgs,env);
        else if (arm64) execve("/usr/bin/qemu-system-aarch64",armArgs,env);
        else execve("/usr/bin/qemu-system-x86_64",args,env);
        _exit(127);
    }
    int rc=4,status=0;
    if (vm<0) goto done;
    struct timespec start,now;
    if (clock_gettime(CLOCK_MONOTONIC,&start)) { kill(vm,SIGKILL); goto reap; }
    unsigned pollCount=0;
    for (;;) {
        pid_t ended=waitpid(vm,&status,WNOHANG);
        if (ended==vm) break;
        if (ended<0 && errno!=EINTR) goto done;
        if (!(++pollCount%4) && !sameDisk(disk)) {
            fprintf(stderr,"WinPE: target USB disconnected or changed\n");
            rc=7;
            kill(vm,SIGKILL);
            goto reap;
        }
        if (cancelled() || clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec-start.tv_sec>=7200) {
            if (cancelled()) rc=9;
            else fprintf(stderr,"WinPE: preparation timed out\n");
            kill(vm,SIGKILL);
            goto reap;
        }
        usleep(250000);
    }
    if (cancelled()) { rc=9; goto done; }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr,"WinPE: QEMU exited before completing preparation (status %d)\n",status);
        goto done;
    }
    if (fsync(fd) || !sameDisk(disk) || ioctl(fd,BLKRRPART)) goto done;
    int esp=directPartition(disk,1,1048576/disk->sector,(512ULL*1048576)/disk->sector);
    if (esp<0) goto done;
    {
        unsigned char bpb[4096];
        if (pread(esp,bpb,disk->sector,0)!=(ssize_t)disk->sector ||
            isoLe(bpb+11,2)!=disk->sector || !bpb[13] || (bpb[13]&(bpb[13]-1)) ||
            !isoLe(bpb+14,2) || !bpb[16] || isoLe(bpb+17,2) || isoLe(bpb+22,2) ||
            !isoLe(bpb+36,4) || isoLe(bpb+32,4)!=512ULL*1048576/disk->sector ||
            bpb[510]!=0x55 || bpb[511]!=0xaa) {
            close(esp);
            goto done;
        }
    }
    if (bios) {
        unsigned char mbr[512];
        if (pread(fd,mbr,sizeof mbr,0)!=sizeof mbr || mbr[446]!=0x80 ||
            mbr[450]==0xee || mbr[510]!=0x55 || mbr[511]!=0xaa) {
            close(esp);
            goto done;
        }
    }
    close(fd);
    fd=-1;
    char directory[]="/run/fuscus-portable-XXXXXX",source[48];
    if (!mkdtemp(directory)) { close(esp); goto done; }
    snprintf(source,sizeof source,"/proc/self/fd/%d",esp);
    if (sameDisk(disk) && !cancelled() && !mount(source,directory,"vfat",MS_NODEV|MS_NOSUID|MS_NOEXEC,"")) {
        int root=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (root>=0) {
            struct stat st;
            char markerText[35];
            int marker=openat(root,"FUSCUS.OK",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
            if (marker>=0 && !fstat(marker,&st) && S_ISREG(st.st_mode) && st.st_size==34 &&
                read(marker,markerText,sizeof markerText)==34 && !memcmp(markerText,token,32) &&
                !memcmp(markerText+32,"\r\n",2) &&
                (biosOnly || (portableBootFile(root,arm64?"EFI/BOOT/BOOTAA64.EFI":
                    ia32?"EFI/BOOT/BOOTIA32.EFI":"EFI/BOOT/BOOTX64.EFI") &&
                    portableBootFile(root,"EFI/Microsoft/Boot/BCD"))) &&
                (!bios || (portableBootFile(root,"bootmgr") && portableBootFile(root,"Boot/BCD"))) &&
                sameDisk(disk) && !cancelled() && !unlinkat(root,"FUSCUS.OK",0) && !syncfs(root)) rc=0;
            if (marker>=0) close(marker);
            close(root);
        }
        if (umount2(directory,0)) rc=7;
    }
    if (rc==4) fprintf(stderr,"WinPE: preparation marker or boot files missing\n");
    rmdir(directory);
    if (!rc && bios) {
        rc=4;
        if (sameDisk(disk) && !cancelled()) {
            u64 seq;
            fd=open(disk->path,O_RDWR|O_EXCL|O_CLOEXEC|O_NOFOLLOW);
            if (fd>=0 && !ioctl(fd,BLKGETDISKSEQ,&seq) && seq==disk->seq &&
                directWindowsBoot(fd,esp,0,0) && !fsync(esp)) rc=0;
        }
    }
    close(esp);
    goto done;
reap:
    while (waitpid(vm,&status,0)<0 && errno==EINTR) {}
done:
    if (fd>=0) {
        if (fsync(fd) && !rc) rc=4;
        close(fd);
    }
    if (cancelled()) rc=9;
    if (!rc && !sameDisk(disk)) rc=7;
    return finishWrite(disk,rc);
}
