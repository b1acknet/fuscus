// SPDX-License-Identifier: GPL-3.0-or-later
// WinPE supplies the ReFS driver. Only a private RAW image is writable.
inline QByteArray refsScript(const Plan &p,const QByteArray &token)
{
    require(p.label.size()<=32 && !p.label.contains(QRegularExpression("[^a-zA-Z0-9 _-]")) &&
        (!p.cluster || p.cluster==4096 || p.cluster==65536),"MSG_052");
    QByteArray options;
    if (p.quick) options+=" quick";
    if (p.cluster) options+=" unit="+QByteArray::number(p.cluster);
    if (!p.label.trimmed().isEmpty()) options+=" label=\""+p.label.trimmed().toLatin1()+"\"";
    QByteArray cmd=R"CMD(@echo off
set "STEP=wpeinit"
wpeinit
if not "%errorlevel%"=="0" goto fail
set "STEP=ReFS"
>X:\refs.txt echo select disk 0
>>X:\refs.txt echo select partition 1
>>X:\refs.txt echo format fs=refs@OPTIONS@
diskpart /s X:\refs.txt
if not "%errorlevel%"=="0" goto fail
>COM1 echo FUSCUS-@TOKEN@
goto stop
:fail
>COM1 echo FAILED-@TOKEN@ %STEP% %ERRORLEVEL%
:stop
wpeutil shutdown
)CMD";
    return cmd.replace("@OPTIONS@",options).replace("@TOKEN@",token).replace("\n","\r\n");
}

inline QByteArray refsLayout(QFile &file,const Plan &p,bool formatted)
{
    require(file.open(QIODevice::ReadOnly) && file.size()==p.size,"MSG_064");
    auto id=ffuGptIdentity(file,512);
    require(file.seek(0),"MSG_064");
    const auto front=file.read(34*512);
    require(front.size()==34*512 && le64(front,512+72)==2 && le32(front,512+80)==128 &&
        le32(front,512+84)==128 && front.mid(1024,16)==QByteArray::fromHex("a2a0d0ebe5b9334487c068b6b72699c7") &&
        front.mid(1152)==QByteArray(127*128,0),"MSG_081");
    const quint64 first=le64(front,1056), last=le64(front,1064);
    require(first>=2048 && first<=last && last<=le64(front,512+48) &&
        file.seek(file.size()-33*512),"MSG_081");
    const auto back=file.read(33*512);
    require(back.size()==33*512 && le64(back,32*512+72)==quint64(p.size/512-33) &&
        file.seek(first*512),"MSG_064");
    const auto boot=file.read(512);
    require(boot.size()==512,"MSG_064");
    if (formatted)
        require(boot.mid(3,8)==QByteArray("ReFS\0\0\0\0",8) && boot.mid(16,4)=="FSRS" &&
            le32(boot,32)==512 && (!p.cluster || le32(boot,36)==unsigned(p.cluster/512)),
            QStringLiteral("WinPE: invalid ReFS volume header"));
    else require(boot==QByteArray(512,0),"MSG_081");
    file.close();
    return id+front+back;
}

inline void formatRefs(const Plan &p,const QString &disk,const QString &dir)
{
    const QFileInfo image(disk);
    require(p.mode==Format && p.fs=="ReFS" && p.gpt && !p.oldBios && p.sector==512 &&
        disk==dir+"/disk.img" && image.isFile() && !image.isSymLink() &&
        QFileInfo(p.input).isFile(),"MSG_052");
    QFile file(disk);
    const auto layout=refsLayout(file,p,false);
    const auto token=QUuid::createUuid().toString(QUuid::Id128).toLatin1();
    prepareStagedPe(p.input,dir,512,refsScript(p,token));
    runStagedPe(dir,token,false,false,false);
    require(refsLayout(file,p,true)==layout,"MSG_081");
}
