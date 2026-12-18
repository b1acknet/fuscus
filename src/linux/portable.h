// SPDX-License-Identifier: GPL-3.0-or-later
// Included in Media. Run Microsoft's BCDBoot from the user's WinPE in an
// isolated VM with a boot image, source ISO and a single writable target.
inline QString portableFirmware(const QString &arch,bool vars)
{
    if (arch=="x86") return vars?"/usr/share/OVMF/OVMF32_VARS_4M.fd":"/usr/share/OVMF/OVMF32_CODE_4M.fd";
    if (arch=="arm64") return vars?"/usr/share/AAVMF/AAVMF_VARS.fd":"/usr/share/AAVMF/AAVMF_CODE.fd";
    return vars?"/usr/share/OVMF/OVMF_VARS_4M.fd":"/usr/share/OVMF/OVMF_CODE_4M.fd";
}

inline bool portableAvailable(const QString &arch,bool biosOnly=false)
{
    if (arch!="amd64" && arch!="arm64" && arch!="x86") return false;
    const bool arm=arch=="arm64";
    if (biosOnly)
        return !arm && QFileInfo("/usr/bin/qemu-system-x86_64").isExecutable() &&
            QFileInfo("/usr/bin/xorriso").isExecutable();
    return QFileInfo(arm?"/usr/bin/qemu-system-aarch64":"/usr/bin/qemu-system-x86_64").isExecutable() &&
        QFileInfo(portableFirmware(arch,false)).isReadable() && QFileInfo(portableFirmware(arch,true)).isReadable();
}

inline QByteArray portableScript(const Plan &p,bool direct=false)
{
    QByteArray script=R"CMD(@echo off
wpeinit
if errorlevel 1 goto fail
> X:\parts.txt echo select disk 0
>>X:\parts.txt echo select partition 1
>>X:\parts.txt echo assign letter=S
>>X:\parts.txt echo select partition 2
>>X:\parts.txt echo assign letter=W
diskpart /s X:\parts.txt
if errorlevel 1 goto fail
if not exist S:\FUSCUS.TAG goto fail
if not exist W:\Windows\System32\config\SYSTEM goto fail
mkdir S:\EFI\Microsoft\Boot
@CHECKEX@
bcdboot W:\Windows /s S: /f UEFI /v@OPTIONS@
if errorlevel 1 goto fail
bcdedit /store S:\EFI\Microsoft\Boot\BCD /set {default} recoveryenabled No
if errorlevel 1 goto fail
reg load HKLM\Fuscus W:\Windows\System32\config\SYSTEM
if errorlevel 1 goto fail
rem Select the control set Windows will load on the next normal boot.
setlocal EnableExtensions DisableDelayedExpansion
set "CS="
for /f "tokens=1,2,3" %%A in ('reg query HKLM\Fuscus\Select /v Default') do if /i "%%A"=="Default" if /i "%%B"=="REG_DWORD" set /a "CS=%%C"
if not defined CS goto hivefail
if %CS% lss 1 goto hivefail
if %CS% gtr 999 goto hivefail
set "CS=00%CS%"
set "ROOTKEY=HKLM\Fuscus\ControlSet%CS:~-3%"
reg query "%ROOTKEY%\Control" >nul
if errorlevel 1 goto hivefail
reg add "%ROOTKEY%\Control" /v PortableOperatingSystem /t REG_DWORD /d 1 /f
if errorlevel 1 goto hivefail
set "VERIFIED="
for /f "tokens=1,2,3" %%A in ('reg query "%ROOTKEY%\Control" /v PortableOperatingSystem') do if /i "%%A"=="PortableOperatingSystem" if /i "%%B"=="REG_DWORD" if /i "%%C"=="0x1" set "VERIFIED=1"
if not defined VERIFIED goto hivefail
@SAN@endlocal
reg unload HKLM\Fuscus
if errorlevel 1 goto fail
if not exist S:\EFI\Boot\bootx64.efi goto fail
if not exist S:\EFI\Microsoft\Boot\BCD goto fail
echo OK>S:\FUSCUS.OK
goto shutdown
:hivefail
endlocal
reg unload HKLM\Fuscus
:fail
:shutdown
wpeutil shutdown
)CMD";
    if (direct) {
        // In cmd.exe a digit immediately preceding ">" is a file descriptor.
        // Prefix redirection so all 32 token characters reach the marker.
        script.replace("echo OK>S:\\FUSCUS.OK", ">S:\\FUSCUS.OK echo "+p.portableToken.toLatin1());
        const QByteArray offlineSettings=(p.offlineDrives || p.sMode)?R"CMD(
dism /Image:W:\ /Apply-Unattend:X:\Windows\System32\fuscus-unattend.xml
if errorlevel 1 goto fail
)CMD":"";
        const auto apply=QByteArray(R"CMD(wpeinit
if errorlevel 1 goto fail
setlocal EnableExtensions EnableDelayedExpansion
set "INSTALL="
for %%D in (C D E F G H I J K L M N O P Q R T U V Y Z) do (
  for %%F in (install.wim install.esd install.swm) do (
    if exist %%D:\sources\%%F if exist %%D:\sources\boot.wim (
      if defined INSTALL goto fail
      set "INSTALL=%%D:\sources\%%F"
    )
  )
)
if not defined INSTALL goto fail
> X:\parts.txt echo select disk 0
>>X:\parts.txt echo clean
>>X:\parts.txt echo convert gpt
>>X:\parts.txt echo create partition efi size=512
>>X:\parts.txt echo format quick fs=fat32 label=FUSCUS
>>X:\parts.txt echo assign letter=S
>>X:\parts.txt echo create partition primary
>>X:\parts.txt echo format quick fs=ntfs label=Windows
>>X:\parts.txt echo assign letter=W
diskpart /s X:\parts.txt
if errorlevel 1 goto fail
if not exist S:\NUL goto fail
if not exist W:\NUL goto fail
if /I "!INSTALL:~-4!"==".swm" (
  for %%I in ("!INSTALL!") do dism /Apply-Image /ImageFile:"!INSTALL!" /SWMFile:"%%~dpIinstall*.swm" /Index:@INDEX@ /ApplyDir:W:\
) else (
  dism /Apply-Image /ImageFile:"!INSTALL!" /Index:@INDEX@ /ApplyDir:W:\
)
if errorlevel 1 goto fail
@OFFLINE_SETTINGS@
@UNATTEND@
)CMD").replace("@INDEX@",QByteArray::number(p.index))
            .replace("@OFFLINE_SETTINGS@",offlineSettings).replace("@UNATTEND@",
            p.customize()?R"CMD(if not exist W:\Windows\Panther mkdir W:\Windows\Panther
copy /y X:\Windows\System32\fuscus-unattend.xml W:\Windows\Panther\unattend.xml
if errorlevel 1 goto fail
)CMD":"");
        const auto first=script.indexOf("wpeinit"), last=script.indexOf("if not exist W:");
        script.replace(first,last-first,apply);
        if (p.sector==4096)
            script.replace("create partition efi size=512", "create partition efi size=512 offset=1024");
        if (!p.gpt) {
            script.replace("convert gpt","convert mbr");
            script.replace("create partition efi size=512","create partition primary size=512\n>>X:\\parts.txt echo active");
            script.replace("/f UEFI","/f ALL");
            script.replace("reg load HKLM",R"CMD(if not exist S:\bootmgr goto fail
if not exist S:\Boot\BCD goto fail
bcdedit /store S:\Boot\BCD /set {default} recoveryenabled No
if errorlevel 1 goto fail
reg load HKLM)CMD");
        }
        if (p.portableBiosOnly) {
            script.replace("/f ALL","/f BIOS");
            script.replace("mkdir S:\\EFI\\Microsoft\\Boot\n","");
            script.replace("bcdedit /store S:\\EFI\\Microsoft\\Boot\\BCD /set {default} recoveryenabled No\n"
                           "if errorlevel 1 goto fail\n","");
            script.replace("if not exist S:\\EFI\\Boot\\bootx64.efi goto fail\n","");
            script.replace("if not exist S:\\EFI\\Microsoft\\Boot\\BCD goto fail\n","");
        }
        if (!p.quick) script.replace("format quick fs=ntfs","format fs=ntfs");
        QString label=p.label;
        label.replace(QRegularExpression("[^A-Za-z0-9 _-]"),"_");
        label=label.left(32).trimmed();
        if (!label.isEmpty()) script.replace("label=Windows","label=\""+label.toLatin1()+"\"");
    }
    // src/wue.c Windows To Go. Fail if the requested CA 2023 files are absent.
    QByteArray options=p.build>=26100 ? " /offline" : "";
    if (p.ms2023) options+=" /bootex";
    if (direct && !p.portableBiosOnly) {
        script.replace("bcdboot W:",R"CMD(set "BCDOPTS="
bcdboot /? | find /i "/offline" >nul
if not errorlevel 1 set "BCDOPTS=/offline"
@BOOTEX@
bcdboot W:)CMD");
        script.replace("@BOOTEX@",p.ms2023?R"CMD(bcdboot /? | find /i "/bootex" >nul
if errorlevel 1 goto fail
set "BCDOPTS=%BCDOPTS% /bootex")CMD":"");
        options=" %BCDOPTS%";
    }
    script.replace("@OPTIONS@",p.portableBiosOnly?QByteArray():options);
    script.replace("@CHECKEX@",p.ms2023 ? R"(if not exist W:\Windows\Boot\EFI_EX goto fail)" : "");
    script.replace("@SAN@",p.offlineDrives ? R"CMD(reg query "%ROOTKEY%\Services\partmgr" >nul
if errorlevel 1 goto hivefail
reg add "%ROOTKEY%\Services\partmgr\Parameters" /v SanPolicy /t REG_DWORD /d 4 /f
if errorlevel 1 goto hivefail
set "VERIFIED="
for /f "tokens=1,2,3" %%A in ('reg query "%ROOTKEY%\Services\partmgr\Parameters" /v SanPolicy') do if /i "%%A"=="SanPolicy" if /i "%%B"=="REG_DWORD" if /i "%%C"=="0x4" set "VERIFIED=1"
if not defined VERIFIED goto hivefail
)CMD" : "");
    if (p.arch=="arm64") script.replace("bootx64.efi","bootaa64.efi");
    if (p.arch=="x86") script.replace("bootx64.efi","bootia32.efi");
    // DISM may return a signed HRESULT. ERRORLEVEL 1 only catches positives.
    script.replace("if errorlevel 1 goto fail","if not \"%errorlevel%\"==\"0\" goto fail");
    return script.replace("\n","\r\n");
}

inline void peDisk(const Plan &p,const QString &root,const QString &dir,bool direct=false,
                   const QByteArray &startup={})
{
    auto boot=find(root,"sources/boot.wim");
    const QString arch=p.arch=="arm64"?"aa64":p.arch=="x86"?"ia32":"x64";
    const auto loader=find(root,"efi/boot/boot"+arch+".efi");
    require(!boot.isEmpty(),"MSG_091");
    if (!p.portableBiosOnly)
        require(!loader.isEmpty() && (!direct || efiArchitecture(loader)==arch),"MSG_091");
    QString pe=dir+"/pe.img", wim=dir+"/boot.wim";
    quint32 bootIndex=0;
    const auto images=wimImagesFile(boot,bootIndex);
    const auto *image=winPeImage(images,bootIndex);
    const int architecture=p.arch=="arm64"?12:p.arch=="x86"?0:9;
    require(image && (!direct || image->architecture==architecture),"MSG_091");
    run("wimlib-imagex",{"export",boot,QString::number(image->index),wim,"--boot"});
    if (p.sector==4096)
        run("wimlib-imagex",{"extract",wim,"1","/Windows/System32/drivers/stornvme.sys","--to-stdout"});
    save(dir+"/winpeshl.ini","[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c X:\\Windows\\System32\\fuscus.cmd\r\n");
    save(dir+"/fuscus.cmd",startup.isEmpty()?portableScript(p,direct):startup);
    QStringList files={"winpeshl.ini","fuscus.cmd"};
    if (direct && p.customize()) {
        save(dir+"/fuscus-unattend.xml",answer(p));
        files<<"fuscus-unattend.xml";
    }
    for (const QString &file : files)
        run("wimlib-imagex",{"update",wim,"1","--command=add \""+dir+"/"+file+"\" /Windows/System32/"+file});
    if (p.portableBiosOnly) {
        const auto sector=find(root,"boot/etfsboot.com");
        require(!sector.isEmpty() && QFileInfo(sector).size()==4096 &&
            !find(root,"bootmgr").isEmpty() && !find(root,"boot/bcd").isEmpty(),"MSG_091");
        const auto bootPrompt=find(root,"boot/bootfix.bin");
        require(bootPrompt.isEmpty() || QFile::remove(bootPrompt),"MSG_065");
        require(QFile::remove(boot) && QFile::rename(wim,boot),"MSG_065");
        run("/usr/bin/xorriso",{"-as","mkisofs","-iso-level","3","-J","-R",
            "-b",QDir(root).relativeFilePath(sector),"-no-emul-boot","-boot-load-size","8",
            "-o",dir+"/winpe-bios.iso",root});
        return;
    }
    const qint64 wimSize=QFileInfo(wim).size();
    require(wimSize>0 && wimSize<4294967296LL,"MSG_089");
    const qint64 peMiB=qMax<qint64>(1024,(wimSize+MiB-1)/MiB+128);
    create(dir+"/bootdisk.img",(peMiB+2)*MiB);
    run("/usr/sbin/sfdisk",{"--no-reread","--no-tell-kernel",dir+"/bootdisk.img"},
        "label: gpt\nstart=2048,size="+QByteArray::number(peMiB*2048)+",type=uefi\n");
    create(pe,peMiB*MiB);
    run("/usr/sbin/mkfs.fat",{"-F","32",pe});
    for (QString name : {"boot","efi"})
        run("mcopy",{"-s","-i",pe,find(root,name),"::/"});
    run("mmd",{"-i",pe,"::/sources"});
    run("mcopy",{"-i",pe,wim,"::/sources/boot.wim"});
    overlay(dir+"/bootdisk.img",pe,MiB);
}

inline QString preparePortableBoot(const Plan &p,const QString &dir)
{
    try {
        require(p.size>=32*1024*MiB,"MSG_089");
        require(portableAvailable(p.arch,p.portableBiosOnly) && (p.arch!="arm64" || p.gpt) &&
            (!p.portableBiosOnly || (!p.gpt && !p.ms2023)),"WinPE: QEMU / UEFI firmware");
        checkInstallSet(p.input);
        const auto info=windowsInfo(p.input);
        require(info.portableArch==p.arch && info.editionIndexes.contains(p.index),"MSG_081");
        require(p.sector==512 || (p.sector==4096 && p.gpt && !p.portableBiosOnly &&
            info.build>=10240 && p.size%p.sector==0),"MSG_052");
        const QString root=dir+"/winpe";
        require(QDir().mkdir(root),"MSG_065");
        run("7z",{"x","-y","-ssc-","-o"+root,"-ir!boot","-ir!efi","-ir!bootmgr","-ir!sources/boot.wim","--",p.input});
        normalizeIsoTree(root);
        mergeEfiFat(root,p.efiFiles);
        peDisk(p,root,dir,true);
        if (!p.portableBiosOnly)
            require(QFile::copy(portableFirmware(p.arch,true),dir+"/vars.fd"),"WinPE: UEFI firmware");
        require(QFile::link(QFileInfo(p.input).absoluteFilePath(),dir+"/source.iso"),"MSG_065");
        return {};
    } catch (const QString &error) { return error; }
}

inline void portable(const Plan &p,const QString &root,const QString &dir)
{
    require(p.size>=32*1024*MiB,"MSG_089");
    auto install=installationImage(root);
    require(!install.isEmpty(),"MSG_081");
    peDisk(p,root,dir);
    QString disk=dir+"/disk.img", esp=dir+"/esp.img", nt=dir+"/windows.img";
    Size length=(p.size/MiB-514)*MiB;
    create(disk,p.size);
    run("/usr/sbin/sfdisk",{"--no-reread","--no-tell-kernel",disk},
        "label: gpt\nstart=2048,size=1048576,type=uefi\nstart=1050624,size="+QByteArray::number(length/512)+
        ",type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n");
    create(esp,512*MiB);
    run("/usr/sbin/mkfs.fat",{"-F","32","-h","2048",esp});
    save(dir+"/FUSCUS.TAG","Fuscus");
    run("mcopy",{"-i",esp,dir+"/FUSCUS.TAG","::/"});
    overlay(disk,esp,MiB);
    create(nt,length);
    run("/usr/sbin/mkfs.ntfs",{"-F","-Q","-p","1050624","-L",p.label,nt});
    run("wimlib-imagex",applyWindowsImage(install,p.index,nt));
    if (p.customize()) {
        save(dir+"/autounattend.xml",answer(p));
        run("/usr/sbin/ntfscp",{nt,dir+"/autounattend.xml","/autounattend.xml"});
    }
    overlay(disk,nt,513*MiB);
    QFile::remove(nt);
    require(QFile::copy("/usr/share/OVMF/OVMF_VARS_4M.fd",dir+"/vars.fd"),"OVMF");
    QProcess vm;
    vm.setWorkingDirectory(dir);
    vm.setStandardOutputFile(QProcess::nullDevice());
    vm.start("qemu-system-x86_64",{"-machine","q35","-accel","tcg","-cpu","max","-m","2400",
        "-smp","2","-nic","none","-display","none","-monitor","none","-serial","none",
        "-no-reboot","-sandbox","on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-drive","if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
        "-drive","if=pflash,format=raw,file=vars.fd","-drive","file=disk.img,format=raw,if=ide,index=0",
        "-device","qemu-xhci","-drive","id=pe,if=none,file=bootdisk.img,format=raw",
        "-device","usb-storage,drive=pe,bootindex=1"});
    vm.closeWriteChannel();
    QElapsedTimer timer;
    timer.start();
    while (vm.state()!=QProcess::NotRunning && !vm.waitForFinished(250) &&
           !cancelled && timer.elapsed()<20*60*1000) {}
    if (cancelled || vm.state()!=QProcess::NotRunning) {
        vm.kill(); vm.waitForFinished();
        throw QString("WinPE — ")+vm.errorString();
    }
    require(vm.exitStatus()==QProcess::NormalExit && vm.exitCode()==0,
        "WinPE — "+QString::fromLocal8Bit(vm.readAllStandardError()));
    auto drive=disk+"@@1048576";
    for (QString file : {"FUSCUS.OK","EFI/BOOT/BOOTX64.EFI","EFI/Microsoft/Boot/BCD"})
        run("mdir",{"-i",drive,"::/"+file});
    run("mdel",{"-i",drive,"::/FUSCUS.TAG","::/FUSCUS.OK"});
}
