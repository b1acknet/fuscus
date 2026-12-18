// SPDX-License-Identifier: GPL-3.0-or-later
// Run DISM on regular images. No USB passthrough or host mounts.
// sfdisk may recover a damaged GPT using just one copy. Before relocating
// either copy, require both checksums and an identical partition array.
inline QByteArray ffuGptIdentity(QFile &disk,unsigned sector)
{
    require((sector==512 || sector==4096) && disk.size()>=6*sector &&
        disk.size()%sector==0,"MSG_052");
    const quint64 last=quint64(disk.size())/sector-1;
    auto crc=[](const QByteArray &data) {
        static const auto table=[] {
            std::array<quint32,256> values{};
            for (quint32 i=0;i<256;++i) {
                quint32 v=i;
                for (int bit=0;bit<8;++bit) v=(v>>1)^((v&1)?0xedb88320u:0u);
                values[i]=v;
            }
            return values;
        }();
        quint32 v=0xffffffffu;
        for (unsigned char b : data) v=table[(v^b)&255]^(v>>8);
        return ~v;
    };
    auto read=[&](quint64 lba,quint64 size) {
        require(!cancelled,"MSG_211");
        require(lba<=last && disk.seek(lba*sector),"MSG_064");
        const auto data=disk.read(size);
        require(quint64(data.size())==size,"MSG_064");
        return data;
    };
    auto header=[&](quint64 here,quint64 other) {
        auto h=read(here,sector);
        const unsigned length=le32(h,12);
        require(h.startsWith("EFI PART") && length>=92 && length<=sector &&
            le64(h,24)==here && le64(h,32)==other,"MSG_081");
        const auto expected=le32(h,16);
        qToLittleEndian<quint32>(0,h.data()+16);
        require(crc(h.left(length))==expected,"MSG_081");
        return h;
    };
    const auto primary=header(1,last), backup=header(last,1);
    require(primary.mid(40,32)==backup.mid(40,32) &&
        primary.mid(80,12)==backup.mid(80,12),"MSG_081");
    const auto first=le64(primary,40), end=le64(primary,48);
    const auto front=le64(primary,72), rear=le64(backup,72);
    const quint64 bytes=quint64(le32(primary,80))*le32(primary,84);
    const quint64 blocks=(bytes+sector-1)/sector;
    require(bytes && bytes<=64*MiB && le32(primary,84)>=128 &&
        first<=end && front>=2 && front<first && blocks<=first-front &&
        rear>end && rear<last && blocks<=last-rear,"MSG_081");
    const auto entries=read(front,bytes);
    require(crc(entries)==le32(primary,88) && entries==read(rear,bytes),"MSG_081");
    return primary.mid(56,16)+QCryptographicHash::hash(entries,QCryptographicHash::Sha256);
}

inline QByteArray ffuApplyScript(const QByteArray &token)
{
    QByteArray cmd=R"CMD(@echo off
set "STEP=wpeinit"
wpeinit
if not "%errorlevel%"=="0" goto fail
set "STEP=source"
set "FFU="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
  if exist %%D:\@TOKEN@.TAG if exist %%D:\FUSCUS.FFU (
    if defined FFU goto fail
    set "FFU=%%D:\FUSCUS.FFU"
  )
)
if not defined FFU goto fail
set "STEP=Apply-FFU"
dism /Apply-FFU /ImageFile:"%FFU%" /ApplyDrive:\\.\PhysicalDrive0
if not "%errorlevel%"=="0" goto fail
>COM1 echo FUSCUS-@TOKEN@
goto stop
:fail
>COM1 echo FAILED-@TOKEN@ %STEP% %ERRORLEVEL%
:stop
wpeutil shutdown
)CMD";
    return cmd.replace("@TOKEN@",token).replace("\n","\r\n");
}

inline QByteArray ffuCaptureScript(const QByteArray &token,int partition)
{
    require(partition>=0 && partition<=128,"MSG_081");
    QByteArray cmd=R"CMD(@echo off
set "STEP=wpeinit"
wpeinit
if not "%errorlevel%"=="0" goto fail
set "STEP=output"
set "FFU="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
  if exist %%D:\@TOKEN@.TAG (
    if defined FFU goto fail
    set "FFU=%%D:\FUSCUS.FFU"
  )
)
if not defined FFU goto fail
set "STEP=Capture-FFU"
dism /Capture-FFU /ImageFile:"%FFU%" /CaptureDrive:\\.\PhysicalDrive0 /Name:Fuscus
if not "%errorlevel%"=="0" goto fail
set "STEP=Optimize-FFU"
dism /Optimize-FFU /ImageFile:"%FFU%"@PART@
if not "%errorlevel%"=="0" goto fail
>COM1 echo FUSCUS-@TOKEN@
goto stop
:fail
>COM1 echo FAILED-@TOKEN@ %STEP% %ERRORLEVEL%
:stop
wpeutil shutdown
)CMD";
    return cmd.replace("@TOKEN@",token).replace("@PART@",partition?
        " /PartitionNumber:"+QByteArray::number(partition):QByteArray()).replace("\n","\r\n");
}

inline void prepareStagedPe(const QString &iso,const QString &dir,unsigned sector,const QByteArray &script)
{
    require(portableAvailable("amd64"),"WinPE: QEMU / OVMF");
    const auto root=dir+"/winpe";
    require(QDir().mkdir(root),"MSG_065");
    run("7z",{"x","-y","-ssc-","-o"+root,"-ir!boot","-ir!efi","-ir!sources/boot.wim","--",iso});
    normalizeIsoTree(root);
    quint32 index=0;
    const auto images=wimImagesFile(find(root,"sources/boot.wim"),index);
    const auto *image=winPeImage(images,index);
    require(image && image->architecture==9 && image->build>=18362,
        QStringLiteral("Operation requires x64 WinPE 1903 or later"));
    Plan pe;
    pe.sector=sector;
    peDisk(pe,root,dir,true,script);
    require(QFile::copy(portableFirmware("amd64",true),dir+"/vars.fd"),"OVMF");
}

inline void runStagedPe(const QString &dir,const QByteArray &token,bool fourK,bool capture,bool transfer)
{
    QStringList args={"-machine","q35","-accel","tcg","-cpu","max","-m","2048","-smp","2",
        "-nic","none","-display","none","-monitor","none","-serial","file:result.log","-no-reboot",
        "-sandbox","on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-drive","if=pflash,format=raw,readonly=on,file="+portableFirmware("amd64",false),
        "-drive","if=pflash,format=raw,file=vars.fd",
        "-drive",capture?"file=disk.img,format=raw,if=none,id=target,snapshot=on":
            "file=disk.img,format=raw,if=none,id=target",
        "-device",fourK?"nvme,id=target-nvme,serial=FUSCUS":"ide-hd,bus=ide.0,drive=target"};
    if (fourK) args<<"-device"<<"nvme-ns,bus=target-nvme,drive=target,nsid=1,logical_block_size=4096,physical_block_size=4096";
    args<<"-device"<<"qemu-xhci"<<"-drive"<<"id=pe,if=none,file=bootdisk.img,format=raw,readonly=on"
        <<"-device"<<"usb-storage,drive=pe,bootindex=1";
    if (transfer) args<<"-drive"<<(capture?"id=src,if=none,file=ffu-source.img,format=raw":
            "id=src,if=none,file=ffu-source.img,format=raw,readonly=on")
        <<"-device"<<"usb-storage,drive=src";
    QProcess vm;
    vm.setWorkingDirectory(dir);
    vm.setStandardOutputFile(QProcess::nullDevice());
    require(!cancelled,"MSG_211");
    vm.start("/usr/bin/qemu-system-x86_64",args);
    vm.closeWriteChannel();
    require(vm.waitForStarted(),vm.errorString());
    QElapsedTimer timer;
    timer.start();
    while (!vm.waitForFinished(250) && vm.state()!=QProcess::NotRunning) {
        if (!cancelled && timer.elapsed()<4*60*60*1000) continue;
        vm.kill();
        vm.waitForFinished();
        throw QString(cancelled?"MSG_211":"WinPE timeout");
    }
    QFile log(dir+"/result.log");
    require(!cancelled,"MSG_211");
    const auto messages=log.open(QIODevice::ReadOnly) && log.size()<=MiB?
        log.readAll().replace("\r","").split('\n'):QList<QByteArray>();
    for (const auto &line : messages)
        if (line.startsWith("FAILED-"+token+" "))
            throw QStringLiteral("WinPE: ")+QString::fromLatin1(line.mid(token.size()+8,120));
    require(vm.exitStatus()==QProcess::NormalExit && !vm.exitCode() &&
        messages.contains("FUSCUS-"+token),
        QStringLiteral("WinPE did not confirm completion. ")+
            QString::fromLocal8Bit(vm.readAllStandardError()).right(500));
}

// Both disks are regular files inside the private job directory. Capture
// operates on a disposable RAW backup. Neither mode passes a USB device.
inline void applyFfuInWinPe(const Plan &p,const QString &snapshot,const QString &disk,
                            int capturePartition=-1)
{
    const auto dir=QFileInfo(disk).absolutePath();
    const auto token=QUuid::createUuid().toString(QUuid::Id128).toLatin1();
    const bool capture=capturePartition>=0;
    prepareStagedPe(p.ffuPe,dir,p.sector,capture?ffuCaptureScript(token,capturePartition):ffuApplyScript(token));
    const auto source=dir+"/ffu-source.img";
    const qint64 size=capture?p.size:QFileInfo(snapshot).size();
    require(size>0 && size<=32LL*1024*1024*MiB,"MSG_089");
    const qint64 total=(size/MiB+size/((capture?8:32)*MiB)+(capture?1024:256))*MiB;
    const bool gptTransfer=total/512>0x100000000LL;
    // Keep one MiB free for the secondary GPT. NTFS needs larger clusters
    // on large volumes to stay below its 32-bit cluster count.
    const qint64 partSize=total-(gptTransfer?2:1)*MiB;
    qint64 cluster=4096;
    while (partSize/cluster>=0xffffffffLL) cluster*=2;
    const auto part=dir+"/ffu-source.part";
    create(source,total);
    // A partitioned NTFS volume gets a drive letter in WinPE. A whole-disk
    // superfloppy NTFS image does not.
    const auto transferLayout=gptTransfer?QByteArray("label: gpt\n"):QByteArray("label: dos\n");
    run("/usr/sbin/sfdisk",{"--no-reread","--no-tell-kernel",source},
        transferLayout+"start=2048,size="+QByteArray::number(partSize/512)+
        (gptTransfer?",type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n":",type=7\n"));
    QByteArray transferId;
    if (gptTransfer) {
        QFile volume(source);
        require(volume.open(QIODevice::ReadOnly),"MSG_064");
        transferId=ffuGptIdentity(volume,512);
    }
    create(part,partSize);
    run("/usr/sbin/mkfs.ntfs",{"-F","-Q","-s","512","-p","2048","-c",QString::number(cluster),
        "-L","FFU_SOURCE",part});
    const auto marker=dir+"/marker";
    save(marker,token);
    run("/usr/sbin/ntfscp",{part,marker,"/"+QString::fromLatin1(token)+".TAG"});
    if (!capture) run("/usr/sbin/ntfscp",{part,snapshot,"/FUSCUS.FFU"});
    // Share the NTFS extents on copy-on-write filesystems. A sparse
    // overlay is still needed for filesystems without range cloning.
    bool shared=false;
    {
        QFile from(part),to(source);
        require(from.open(QIODevice::ReadOnly) && to.open(QIODevice::ReadWrite),"MSG_065");
        struct file_clone_range range{};
        range.src_fd=from.handle();
        range.src_length=partSize;
        range.dest_offset=MiB;
        shared=ioctl(to.handle(),FICLONERANGE,&range)==0;
    }
    if (!shared) overlay(source,part,MiB);
    QFile::remove(part);
    if (!capture) create(disk,p.size);
    runStagedPe(dir,token,p.sector==4096,capture,true);
    QFile result(disk);
    if (capture) {
        // Expose only the known NTFS extent to ntfscat. Never mount guest data.
        QFile volume(source);
        require(volume.open(QIODevice::ReadWrite) && volume.size()==total,"MSG_064");
        const auto mbr=volume.read(512);
        if (gptTransfer) require(ffuGptIdentity(volume,512)==transferId,"MSG_081");
        else require(mbr.size()==512 && le32(mbr,454)==2048 && le32(mbr,458)==partSize/512,"MSG_081");
        // Drop the prefix without rewriting the whole volume on supporting filesystems.
        const bool collapsed=::fallocate(volume.handle(),FALLOC_FL_COLLAPSE_RANGE,0,MiB)==0;
        for (qint64 pos=collapsed?total:MiB;pos<partSize+MiB;) {
            require(!cancelled,"MSG_211");
            const auto length=qMin<qint64>(partSize+MiB-pos,4*MiB);
            require(volume.seek(pos),"MSG_064");
            const auto bytes=volume.read(length);
            require(bytes.size()==length && volume.seek(pos-MiB) &&
                volume.write(bytes)==length,"MSG_065");
            pos+=length;
        }
        require(volume.resize(partSize) && volume.flush(),"MSG_065");
        volume.close();
        run("ntfscat",{source,"/FUSCUS.FFU"},{},snapshot,total);
        return;
    }
    require(result.open(QIODevice::ReadOnly) && result.size()==p.size && result.seek(p.sector),"MSG_064");
    ffuGptIdentity(result,p.sector);
    run("/usr/sbin/sfdisk",{"--sector-size",QString::number(p.sector),"--verify",disk});
}

#include "refs.h"
