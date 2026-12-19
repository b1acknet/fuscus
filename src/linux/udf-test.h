// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

inline void checkUdfMetadata(const QString &directory)
{
    using namespace Media;
    constexpr int block=2048;
    QByteArray image(320*block,0);
    auto put=[&](int sector,int offset,auto value) {
        qToLittleEndian(value,image.data()+sector*block+offset);
    };
    auto tag=[&](int sector,quint16 id) { put(sector,0,id); };
    tag(256,2);
    put(256,16,quint32(3*block));
    put(256,20,quint32(257));
    tag(257,5);
    put(257,188,quint32(260));
    put(257,192,quint32(60));
    tag(258,6);
    put(258,212,quint32(block));
    put(258,256,quint16(1));
    put(258,264,quint32(70));
    put(258,268,quint32(2));
    image[258*block+440]=1;
    image[258*block+441]=6;
    image[258*block+446]=2;
    image[258*block+447]=64;
    image.replace(258*block+451,23,"*UDF Metadata Partition");
    put(258,446+40,quint32(1));
    put(258,446+44,quint32(2));
    tag(259,8);
    // The first physical run holds the FSD and root. The second starts
    // with the file entry. Its data belongs to the physical partition.
    for (int sector : {261,262}) {
        tag(sector,266);
        image[sector*block+27]=char(sector==261?250:251);
        put(sector,56,quint64(3*block));
        put(sector,212,quint32(16));
        put(sector,216,quint32(2*block));
        put(sector,220,quint32(10));
        put(sector,224,quint32(block));
        put(sector,228,quint32(20));
    }
    tag(270,256);
    put(270,404,quint32(1));
    put(270,408,quint16(1));
    tag(271,261);
    image[271*block+27]=4;
    put(271,34,quint16(3));
    put(271,56,quint64(44));
    put(271,172,quint32(44));
    put(271,176,quint16(257));
    image[271*block+176+19]=5;
    put(271,176+24,quint32(2));
    put(271,176+28,quint16(1));
    image.replace(271*block+176+38,5,"\010boot");
    tag(280,261);
    image[280*block+27]=5;
    put(280,34,quint16(1));
    put(280,56,quint64(8));
    put(280,172,quint32(16));
    put(280,176,quint32(8));
    put(280,180,quint32(30));
    int fixture=0;
    auto lookup=[&](bool expected) {
        const auto path=directory+"/udf-metadata-"+QString::number(++fixture)+".bin";
        save(path,image);
        QList<QPair<qint64,qint64>> spans;
        qint64 size=0;
        if (!udfExtents(path,"BOOT",spans,&size)) return !expected;
        return expected && spans.size()==1 &&
            spans.first().first==290*block && spans.first().second==8 && size==8;
    };
    require(lookup(true),"UDF fragmented metadata");
    put(261,228,quint32(19));
    require(lookup(true),"UDF metadata mirror after missing file entry");
    put(262,228,quint32(60));
    require(lookup(false),"UDF metadata mirror outside physical partition");

    // Reuse the directory tree through three non-contiguous VAT entries.
    image.replace(258*block+451,23,QByteArray("*UDF Virtual Partition",23));
    put(258,446+28,quint16(0x200));
    tag(319,261);
    image[319*block+27]=char(248);
    put(319,34,quint16(3));
    put(319,56,quint64(164));
    put(319,172,quint32(164));
    put(319,176,quint16(152));
    for (int i=0;i<3;++i) put(319,176+152+i*4,quint32(i==2?20:10+i));
    require(lookup(true),"UDF 2.00 VAT");
    put(319,176+160,quint32(0xffffffffu));
    require(lookup(false),"UDF unallocated virtual sector");
    put(258,446+28,quint16(0x150));
    image[319*block+27]=0;
    put(319,56,quint64(48));
    put(319,172,quint32(48));
    for (int i=0;i<3;++i) put(319,176+i*4,quint32(i==2?20:10+i));
    image.replace(319*block+189,23,QByteArray("*UDF Virtual Alloc Tbl",23));
    require(lookup(true),"UDF 1.50 VAT");

    // A replacement packet is absolute even though its source is relative.
    image.replace(258*block+451,23,"*UDF Sparable Partition");
    put(258,446+40,quint16(4));
    image[258*block+446+42]=1;
    put(258,446+44,quint32(64));
    put(258,446+48,quint32(250));
    image.replace(250*block+17,18,"*UDF Sparing Table");
    put(250,10,quint16(48));
    put(250,12,quint32(250));
    put(250,48,quint16(1));
    put(250,56,quint32(0));
    put(250,60,quint32(300));
    put(250,8,UdfSparing::crc(image.mid(250*block+16,48)));
    quint8 sum=0;
    for (int i=0;i<16;++i) sum+=quint8(image.at(250*block+i));
    image[250*block+4]=char(sum);
    image.replace(300*block,2*block,image.mid(270*block,2*block));
    image.replace(302*block,block,image.mid(280*block,block));
    require(lookup(true),"UDF sparable partition");
    image[250*block+60]=0;
    require(lookup(false),"UDF damaged sparing table");
}
