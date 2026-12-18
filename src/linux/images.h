// SPDX-License-Identifier: GPL-3.0-or-later
// src/vhd.c file associations and src/bled/decompress_vtsi.c,
// Copyright (c) 2021 longpanda <admin@ventoy.net>, GPL-2.0-or-later.
// Included by media.h in namespace Media.
#include "ffu.h"

inline bool compressedExtension(const QString &ext)
{
    static const QSet<QString> extensions={"ffu","zip","z","gz","lzma","bz2","bzip2","xz","vtsi","zst","vhd","vhdx"};
    return extensions.contains(ext);
}

inline quint32 vtsiChecksum(const QByteArray &bytes)
{
    quint32 sum=0;
    for (unsigned char byte : bytes) sum+=byte;
    return ~sum;
}

inline void unpackVtsi(const Plan &p,const QString &disk)
{
    QFile in(p.input),out(disk);
    require(in.open(QIODevice::ReadOnly),"MSG_064");
    require(in.size()>=512 && in.seek(in.size()-512),"MSG_081");
    auto footer=in.read(512);
    require(footer.size()==512 && footer.startsWith(QByteArray("VENTOY\0\0",8)) &&
        le16(footer,8)==1,"MSG_081");
    const auto check=le32(footer,24);
    footer.replace(24,4,QByteArray(4,0));
    require(vtsiChecksum(footer)==check,"MSG_081");
    const quint64 size=le64(footer,12),offset=le64(footer,36),bytes=24ULL*le32(footer,28);
    require(size>0 && size%512==0 && size<=quint64(p.size),"MSG_089");
    require(bytes && bytes<=64*MiB && offset+bytes>=offset &&
        offset+bytes<=quint64(in.size()-512) && in.seek(offset),"MSG_081");
    const auto segments=in.read(bytes);
    require(quint64(segments.size())==bytes && vtsiChecksum(segments)==le32(footer,32),"MSG_081");
    require(in.seek(0) && out.open(QIODevice::NewOnly|QIODevice::WriteOnly) && out.resize(size),"MSG_065");
    for (int i=0;i<segments.size();i+=24) {
        quint64 start=le64(segments,i),count=le64(segments,i+8);
        require(start<size/512 && count>0 && count<=size/512-start &&
            quint64(in.pos())<=offset && count<=(offset-in.pos())/512,"MSG_081");
        require(out.seek(start*512),"MSG_065");
        for (Size left=count*512;left>0;) {
            require(!cancelled,"MSG_211");
            const Size length=qMin(left,4*MiB);
            auto data=in.read(length);
            require(data.size()==length,"MSG_064");
            require(out.write(data)==length,"MSG_065");
            left-=length;
        }
    }
    require(out.flush(),"MSG_065");
}

inline void expandImage(const Plan &p,const QString &disk)
{
    const auto ext=QFileInfo(p.input).suffix().toLower();
    if (ext=="vhd" || ext=="vhdx")
        run("qemu-img",{"convert","-f",ext=="vhd"?"vpc":"vhdx","-O","raw",p.input,disk});
    else if (ext=="ffu") expandFfu(p,disk);
    else if (ext=="vtsi") unpackVtsi(p,disk);
    else if (ext=="zip") {
        // Never concatenate multiple images into one DD stream.
        const auto manifest=disk+".list";
        run("7z",{"l","-tzip","-ba","-slt","--",p.input},{},manifest);
        QFile entries(manifest);
        require(entries.open(QIODevice::ReadOnly),"MSG_064");
        int files=0;
        while (!entries.atEnd()) {
            auto line=entries.readLine().trimmed();
            if (line=="Folder = -") files++;
            if (line.startsWith("Size = ")) require(line.mid(7).toLongLong()<=p.size,"MSG_089");
        }
        require(files==1,"MSG_081");
        run("7z",{"x","-tzip","-so","-bd","--",p.input},{},disk,p.size);
    } else {
        QString tool=QMap<QString,QString>{{"gz","gzip"},{"z","gzip"},{"bz2","bzip2"},
            {"bzip2","bzip2"},{"xz","xz"},{"lzma","xz"},{"zst","zstd"}}.value(ext);
        require(!tool.isEmpty(),"MSG_081");
        run(tool,{"-dc","--",p.input},{},disk,p.size);
    }
    require(QFileInfo(disk).size()>0 && QFileInfo(disk).size()<=p.size,"MSG_089");
}
