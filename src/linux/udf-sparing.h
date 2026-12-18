// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
// UDF 2.60 sections 2.2.9 and 2.2.12. Original packets are relative
// to their partition. Replacement locations are absolute volume LBAs.
struct UdfSparing {
    quint32 packet=0;
    QMap<quint32,quint32> replacements;

    static quint16 crc(const QByteArray &bytes)
    {
        quint16 value=0;
        for (unsigned char b : bytes) {
            value^=quint16(b)<<8;
            for (int i=0;i<8;++i) value=(value<<1)^((value&0x8000)?0x1021:0);
        }
        return value;
    }

    bool load(QFile &image,const QByteArray &map)
    {
        if (map.size()!=64) return false;
        packet=le16(map,40);
        const auto copies=quint8(map.at(42));
        const auto size=le32(map,44);
        if (!packet || (packet&(packet-1)) || !copies || copies>4 || size<56 || size>65536) return false;
        bool found=false,conflict=false;
        quint32 latest=0;
        for (int i=0;i<copies && !cancelled;++i) {
            const auto block=le32(map,48+i*4);
            if (!image.seek(qint64(block)*2048)) continue;
            const auto table=image.read(size);
            if (table.size()!=size || le16(table,0)!=0 || le32(table,12)!=block ||
                table.mid(17,18)!="*UDF Sparing Table") continue;
            quint8 sum=0;
            for (int n=0;n<16;++n) if (n!=4) sum+=quint8(table[n]);
            const auto count=le16(table,48), length=le16(table,10);
            if (sum!=quint8(table[4]) || length<40+8*count || length>size-16 ||
                crc(table.mid(16,length))!=le16(table,8)) continue;
            QMap<quint32,quint32> entries;
            QSet<quint32> targets;
            bool valid=true;
            for (int j=0;j<count;++j) {
                const auto from=le32(table,56+j*8),to=le32(table,60+j*8);
                if (from>=0xfffffff0u) continue;
                if (from%packet || to%packet || entries.contains(from) || targets.contains(to) ||
                    (qint64(to)+packet)*2048>image.size()) { valid=false; break; }
                entries.insert(from,to);
                targets.insert(to);
            }
            const auto sequence=le32(table,52);
            if (!valid || (found && sequence<latest)) continue;
            if (found && sequence==latest) {
                if (entries!=replacements) conflict=true;
                continue;
            }
            found=true;
            latest=sequence;
            conflict=false;
            replacements=entries;
        }
        return found && !conflict && !cancelled;
    }
};
