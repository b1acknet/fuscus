// SPDX-License-Identifier: GPL-3.0-or-later
// Read Microsoft Full Flash Update stores and export local USB backups.
#include "ffu-dism.h"
#include "ffu-sign.h"

struct FfuInfo { int stores=0; bool unsignedCatalog=false; quint32 partialMask=0; };
constexpr quint64 ffuMaxHashes=4*MiB;
constexpr char ffuBackupPlatform[]="Fuscus.USB.Backup";

inline bool isFfu(const Plan &p)
{
    return p.mode==Compressed && p.input.endsWith(".ffu",Qt::CaseInsensitive);
}

// The extended image header counts targeting records after the manifest.
// Each record has seven UTF-16 character counts followed by UTF-8 strings.
template<class Read>
inline quint64 ffuStoreOffset(Read read,quint64 imageAt,quint64 chunk)
{
    const auto image=read(imageAt,24);
    require(image.size()==24 && image.mid(4,12)=="ImageFlash  " &&
        le32(image,0)>=24 && le32(image,20)==chunk/1024,"MSG_081");
    quint64 pos=imageAt+le32(image,0)+le32(image,16);
    if (le32(image,0)==28) {
        const auto extended=read(imageAt+24,4);
        require(extended.size()==4,"MSG_081");
        const auto count=le32(extended,0);
        require(count<=64,"MSG_081");
        for (quint32 record=0;record<count;++record) {
            const auto sizes=read(pos,28);
            require(sizes.size()==28,"MSG_081");
            pos+=28;
            quint64 totalUnits=0;
            for (int field=0;field<7;++field) totalUnits+=le32(sizes,field*4);
            require(totalUnits<=16384,"MSG_081");
            // Read in chunks without interpreting bytes from the following record.
            for (int field=0;field<7;++field) {
                quint32 units=le32(sizes,field*4);
                while (units) {
                    const auto bytes=read(pos,1);
                    require(bytes.size()==1,"MSG_081");
                    const auto first=quint8(bytes[0]);
                    const int length=first<0x80?1:first<0xe0?2:first<0xf0?3:4;
                    const auto character=length==1?bytes:read(pos,length);
                    QStringDecoder utf8(QStringDecoder::Utf8,QStringConverter::Flag::Stateless |
                        QStringConverter::Flag::ConvertInitialBom);
                    const QString decoded=utf8(character);
                    require(character.size()==length && !utf8.hasError() &&
                        !decoded.isEmpty() && quint64(decoded.size())<=units,"MSG_081");
                    units-=decoded.size();
                    pos+=length;
                }
            }
        }
    }
    return (pos+chunk-1)&~(chunk-1);
}

// V2 producers may pack adjacent store headers or align each to a
// security chunk. An UpdateType of zero alone is not a header signature.
template<class Read>
inline quint64 nextFfuStore(Read read,quint64 end,quint64 chunk,unsigned index,unsigned count)
{
    const quint64 aligned=(end+chunk-1)&~(chunk-1);
    if (index==count || end==aligned) return aligned;
    const auto probe=read(end,262);
    require(probe.size()==262,"MSG_081");
    if (le16(probe,4)==2 && le16(probe,6)==0 && le16(probe,248)==count &&
        le16(probe,250)==index+1 && le32(probe,204)>=512 && le32(probe,208)) return end;
    const auto padding=read(end,aligned-end);
    require(quint64(padding.size())==aligned-end &&
        std::all_of(padding.cbegin(),padding.cend(),[](char c){ return !c; }),"FFU store alignment");
    return aligned;
}

inline FfuInfo inspectFfu(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    const auto sec=file.read(32);
    if (sec.size()!=32 || sec.mid(4,12)!="SignedImage ") return {};
    const quint64 chunk=1024ULL*le32(sec,16);
    if (chunk<1024 || chunk>4*MiB || (chunk&(chunk-1))) return {};
    auto align=[chunk](quint64 size) { return (size+chunk-1)&~(chunk-1); };
    const quint64 imageAt=align(quint64(le32(sec,0))+le32(sec,24)+le32(sec,28));
    auto read=[&](quint64 pos,qsizetype size) {
        return pos<=quint64(file.size()) && file.seek(pos)?file.read(size):QByteArray();
    };
    quint64 storeAt;
    try { storeAt=ffuStoreOffset(read,imageAt,chunk); }
    catch (const QString &) { return {}; }
    if (!file.seek(storeAt)) return {};
    const auto store=file.read(262);
    if (store.size()<248) return {};
    const auto version=le16(store,4);
    // UI hints only. expandFfu independently authenticates the selection.
    const int count=version==1?1:version==2 && store.size()==262?le16(store,248):0;
    if (count<1 || count>32) return {};
    FfuInfo info{count,!le32(sec,24)};
    for (int i=0;i<count;++i) {
        const auto current=read(storeAt,version==1?248:262);
        if (current.size()<(version==1?248:262) || le16(current,4)!=version ||
            (version==2 && (le16(current,248)!=count || le16(current,250)!=i+1))) return {};
        if (le32(current,0) || le32(current,216) || le32(current,220)) {
            if (le32(current,0)!=1 || !le32(current,216) || !le32(current,220)) return {};
            info.partialMask|=quint32(1)<<i;
        }
        if (version==2) {
            try {
                storeAt=nextFfuStore(read,storeAt+262+2ULL*le16(current,260)+
                    le32(current,220)+le32(current,212),chunk,i+1,count);
            } catch (const QString &) { return {}; }
        }
    }
    return info;
}

inline QByteArray decodeFfuBlock(unsigned algorithm,const QByteArray &encoded,qsizetype size)
{
    if (!algorithm) {
        require(encoded.size()==size,"MSG_081");
        return encoded;
    }
    QByteArray decoded(size,Qt::Uninitialized);
    const auto *src=reinterpret_cast<const uint8_t *>(encoded.constData());
    auto *dest=reinterpret_cast<uint8_t *>(decoded.data());
    size_t bytes=size;
    int status;
    switch (algorithm) {
    case 2: status=libfwnt_lznt1_decompress(src,encoded.size(),dest,&bytes,nullptr); break;
    case 4: status=libfwnt_lzxpress_huffman_decompress(src,encoded.size(),dest,&bytes,nullptr); break;
    default: status=libfwnt_lzxpress_decompress(src,encoded.size(),dest,&bytes,nullptr); break;
    }
    require(status==1 && bytes==size_t(size),"MSG_081");
    return decoded;
}

// Validate the snapshot, never a second read of the caller's original file.
inline void stageFfuBase(const Plan &p,QFile &out,const QByteArray &checks,quint32 count)
{
    QFile source(p.ffuBase);
    struct stat before{}, after{};
    require(QFileInfo(p.ffuBase).isFile() && source.open(QIODevice::ReadOnly) &&
        !fstat(source.handle(),&before) && S_ISREG(before.st_mode) && before.st_size==p.size &&
        out.seek(0),QStringLiteral("Partial FFU requires a raw base file exactly as large as the target"));
    const bool cloned=ioctl(out.handle(),FICLONE,source.handle())==0;
    if (!cloned) require(out.resize(0) && out.seek(0),"MSG_065");
    for (qint64 left=cloned?0:p.size;left>0;) {
        require(!cancelled,"MSG_211");
        const auto n=qMin(left,4*MiB);
        const auto data=source.read(n);
        require(data.size()==n,"MSG_064");
        require(out.write(data)==n,"MSG_065");
        left-=n;
    }
    require(!fstat(source.handle(),&after) && before.st_size==after.st_size &&
        before.st_ctim.tv_sec==after.st_ctim.tv_sec && before.st_ctim.tv_nsec==after.st_ctim.tv_nsec &&
        out.flush() && out.size()==p.size,QStringLiteral("FFU base changed or snapshot failed"));
    qsizetype at=0;
    for (quint32 i=0;i<count;++i) {
        require(!cancelled,"MSG_211");
        require(checks.size()-at>=12,"MSG_081");
        const quint64 sector=le32(checks,at), offset=le32(checks,at+4), length=le32(checks,at+8);
        at+=12;
        const quint64 start=sector*p.sector+offset;
        require(offset<p.sector && length && length<=quint64(checks.size()-at) &&
            start<=quint64(p.size) && length<=quint64(p.size)-start,"MSG_081");
        require(out.seek(start) && out.read(length)==checks.mid(at,length),
            QStringLiteral("FFU base mismatch at sector %1, offset %2").arg(sector).arg(offset));
        at+=length;
    }
    require(count && at==checks.size(),"MSG_081");
}

inline void finishFfuExport(QFile &output,QByteArray security,const QByteArray &hashes,
                            const FfuIdentity *identity)
{
    require(security.size()==32 && le32(security,0)==32 && !le32(security,24) &&
        le32(security,28)==hashes.size() && output.flush(),"FFU security header");
    const quint64 chunk=1024ULL*le32(security,16);
    auto align=[chunk](quint64 n) { return (n+chunk-1)&~(chunk-1); };
    const quint64 imageAt=align(security.size()+hashes.size());
    require(!cancelled,"MSG_211");
    const auto catalog=identity?signFfuTable(*identity,hashes):QByteArray();
    qToLittleEndian<quint32>(catalog.size(),security.data()+24);
    const auto start=align(security.size()+catalog.size()+hashes.size());
    if (start!=imageAt) {
        // Move backwards only when the catalog crosses a chunk boundary.
        // No extra disk-sized copy or second read of the original is needed.
        quint64 end=output.size();
        while (end>imageAt) {
            require(!cancelled,"MSG_211");
            const auto bytes=qMin<quint64>(4*MiB,end-imageAt);
            end-=bytes;
            require(output.seek(end),"MSG_064");
            const auto data=output.read(bytes);
            require(quint64(data.size())==bytes && output.seek(end+start-imageAt) &&
                output.write(data)==data.size(),"MSG_065");
        }
    }
    const QByteArray padding(start-security.size()-catalog.size()-hashes.size(),0);
    require(output.seek(0) && output.write(security)==security.size() &&
        output.write(catalog)==catalog.size() && output.write(hashes)==hashes.size() &&
        output.write(padding)==padding.size() && output.flush(),"MSG_065");
}

inline void expandFfu(const Plan &p,const QString &disk,bool verifyCapture=false,
                      const FfuIdentity *captureIdentity=nullptr)
{
    // The external provider must consume the same bytes we authenticated.
    QTemporaryFile snapshot(disk+".XXXXXX");
    QFile in(p.input);
    // Sign only the exact open file whose complete payload has passed verification.
    require(!captureIdentity || (verifyCapture && p.ffuPe.isEmpty()),"MSG_081");
    auto mode=captureIdentity?QIODevice::ReadWrite:QIODevice::ReadOnly;
    require(in.open(mode|QIODevice::ExistingOnly),"MSG_064");
    if (!p.ffuPe.isEmpty()) {
        require(p.ffuBase.isEmpty() && !p.ffuStore && snapshot.open(),"MSG_065");
        // A reflink provides a private snapshot without duplicating data.
        const bool cloned=ioctl(snapshot.handle(),FICLONE,in.handle())==0;
        if (!cloned) require(snapshot.resize(0) && snapshot.seek(0),"MSG_065");
        for (qint64 left=cloned?0:in.size();left>0;) {
            require(!cancelled,"MSG_211");
            const auto n=qMin(left,4*MiB);
            const auto bytes=in.read(n);
            require(bytes.size()==n,"MSG_064");
            require(snapshot.write(bytes)==n,"MSG_065");
            left-=n;
        }
        require(snapshot.flush() && snapshot.size()==in.size() && !snapshot.fileName().isEmpty(),"MSG_065");
        snapshot.close();
        in.close();
        in.setFileName(snapshot.fileName());
        require(in.open(QIODevice::ReadOnly),"MSG_064");
    }
    auto read=[&](quint64 offset,qsizetype size) {
        require(offset<=quint64(in.size()) && quint64(size)<=quint64(in.size())-offset &&
            in.seek(offset),"MSG_081");
        auto bytes=in.read(size);
        require(bytes.size()==size,"MSG_064");
        return bytes;
    };
    const auto security=read(0,32);
    const quint64 header=le32(security,0), chunk=1024ULL*le32(security,16);
    const quint64 tableAt=header+le32(security,24), tableSize=le32(security,28);
    require(header>=32 && security.mid(4,12)=="SignedImage " &&
        chunk>=1024 && chunk<=4*MiB && (chunk&(chunk-1))==0 &&
        le32(security,20)==0x800c && tableSize<=ffuMaxHashes*32,"MSG_081");
    auto align=[&](quint64 pos) { return (pos+chunk-1)&~(chunk-1); };
    const quint64 imageAt=align(tableAt+tableSize);
    require(tableSize && tableSize%32==0,"MSG_081");
    const quint64 hashedBlocks=tableSize/32;
    const auto hashes=read(tableAt,tableSize);
    const quint64 catalogSize=tableAt-header;
    if (catalogSize) {
        require(catalogSize<=16*MiB &&
            Revocation::verifyFfuCatalog(read(header,catalogSize),hashes),
            QStringLiteral("FFU catalog signature or trust check failed"));
    } else require(p.allowUnsignedFfu,QStringLiteral("FFU catalog is absent"));
    auto verifyChunk=[&](const QByteArray &data,quint64 index) {
        require(index<hashedBlocks && QCryptographicHash::hash(data,QCryptographicHash::Sha256)==
            hashes.mid(32*index,32),"MSG_081");
    };
    // Authenticate the exact metadata bytes handed to the parser. Re-reading
    // the file for a separate verification pass would leave a race.
    QByteArray verifiedChunk;
    quint64 verifiedIndex=~quint64(0);
    // Only payload reads may switch to logical offsets in the decoded stream.
    struct PackedBlock { quint64 logical,physical,length,packed; };
    QList<PackedBlock> packedBlocks;
    quint64 logicalEnd=in.size(), decodedEnd=0;
    quint64 cachedOffset=~quint64(0);
    QByteArray decoded;
    unsigned codec=0;
    bool implicitStorePadding=false;
    auto readChunk=[&](quint64 offset) {
        if (implicitStorePadding && offset<logicalEnd && logicalEnd-offset<chunk) {
            // Only synthesize the final hash input. readVerified still
            // rejects any descriptor addressing bytes beyond the file.
            return read(offset,logicalEnd-offset).leftJustified(chunk,'\0');
        }
        if (packedBlocks.isEmpty() || offset<packedBlocks.first().logical)
            return read(offset,chunk);
        auto it=std::upper_bound(packedBlocks.cbegin(),packedBlocks.cend(),offset,
            [](quint64 pos,const PackedBlock &entry) { return pos<entry.logical; });
        --it;
        QByteArray result;
        result.reserve(chunk);
        while (quint64(result.size())<chunk) {
            require(!cancelled,"MSG_211");
            // A final partial logical chunk may have implicit zero padding.
            // These bytes enter verifyChunk and are never written to the target.
            if (it==packedBlocks.cend() && offset==decodedEnd && offset<logicalEnd) {
                require(logicalEnd-offset==chunk-quint64(result.size()),"MSG_081");
                result.append(QByteArray(logicalEnd-offset,0));
                break;
            }
            require(it!=packedBlocks.cend() && offset>=it->logical &&
                offset-it->logical<it->length,"MSG_081");
            if (cachedOffset!=it->logical) {
                decoded=decodeFfuBlock(codec,read(it->physical,it->packed),it->length);
                cachedOffset=it->logical;
            }
            const auto start=offset-it->logical;
            const auto take=qMin(chunk-quint64(result.size()),it->length-start);
            result.append(decoded.constData()+start,take);
            offset+=take;
            ++it;
        }
        return result;
    };
    auto readVerified=[&](quint64 offset,qsizetype amount) {
        require(offset>=imageAt && amount>=0 && offset<=logicalEnd &&
            quint64(amount)<=logicalEnd-offset,"MSG_081");
        QByteArray result;
        result.reserve(amount);
        while (amount>0) {
            require(!cancelled,"MSG_211");
            const quint64 index=(offset-imageAt)/chunk;
            if (index!=verifiedIndex) {
                verifiedChunk=readChunk(imageAt+index*chunk);
                verifyChunk(verifiedChunk,index);
                verifiedIndex=index;
            }
            const auto start=(offset-imageAt)%chunk;
            const auto take=qMin<qsizetype>(amount,chunk-start);
            result.append(verifiedChunk.constData()+start,take);
            offset+=take;
            amount-=take;
        }
        return result;
    };
    const auto image=readVerified(imageAt,24);
    require(image.mid(4,12)=="ImageFlash  " && le32(image,0)>=24 &&
        le32(image,20)==chunk/1024,"MSG_081");
    const quint64 manifestSize=le32(image,16);
    require(manifestSize<=4*MiB,"MSG_081");
    const auto manifest=readVerified(imageAt+le32(image,0),manifestSize);
    const quint64 storeAt=ffuStoreOffset(readVerified,imageAt,chunk);
    struct Store {
        quint64 descriptorsAt,size,entries,payload,payloadSize,block;
        unsigned compression;
        bool full, localBackup;
        quint32 checks,checkSize;
    };
    QList<Store> stores;
    quint64 next=storeAt;
    unsigned total=1;
    for (unsigned index=1;index<=total;++index) {
        const auto store=readVerified(next,248);
        const unsigned version=le16(store,4);
        const unsigned revision=le16(store,8);
        const bool compressed=version==1 && revision==3;
        const quint64 block=le32(store,204);
        require((version==1 || version==2) && le16(store,6)==0 &&
            (revision==1 || revision==2 || compressed) &&
            block>=512 && block<=4*MiB && block%512==0,"MSG_081");
        quint64 offset=next+248, payloadSize=0;
        unsigned compression=0;
        if (compressed) {
            compression=le32(readVerified(offset,4),0);
            require(compression>=1 && compression<=4,"MSG_081");
            offset+=4;
        }
        if (version==2) {
            const auto extra=readVerified(offset,14);
            const unsigned declared=le16(extra,0);
            require(declared>0 && declared<=32 && le16(extra,2)==index &&
                (index==1 || total==declared),"MSG_081");
            total=declared;
            payloadSize=le64(extra,4);
            require(payloadSize && payloadSize%block==0,"MSG_081");
            offset+=14+2ULL*le16(extra,12);
        } else require(index==1 && total==1,"MSG_081");
        const quint64 entries=le32(store,208), size=le32(store,212);
        require(entries && entries<=size/16 && size<=64*MiB,"MSG_081");
        const quint64 validationSize=le32(store,220);
        const bool full=!le32(store,0) && !le32(store,216) && !validationSize;
        require(full || (le32(store,0)==1 && le32(store,216)>0 &&
            le32(store,216)<=validationSize/13 && validationSize<=64*MiB),
            QStringLiteral("Unsupported FFU update type or missing base validation"));
        offset+=validationSize;
        require(offset<=quint64(in.size()) && size<=quint64(in.size())-offset,"MSG_081");
        const bool localBackup=version==1 &&
            store.mid(12,sizeof ffuBackupPlatform)==QByteArray(ffuBackupPlatform,sizeof ffuBackupPlatform);
        stores.append({offset,size,entries,0,payloadSize,block,compression,full,localBackup,
            le32(store,216),le32(store,220)});
        next=nextFfuStore(readVerified,offset+size,chunk,index,total);
    }
    quint64 payloadAt=next;
    if (stores.first().payloadSize && logicalEnd!=align(logicalEnd)) {
        require(logicalEnd>payloadAt && align(logicalEnd)==imageAt+hashedBlocks*chunk,"MSG_081");
        implicitStorePadding=true;
    }
    if (stores.size()==1 && !stores.first().payloadSize) {
        require(next<=quint64(in.size()),"MSG_081");
        stores.first().payloadSize=quint64(in.size())-next;
    }
    // Infer inter-store padding only when the complete authenticated
    // geometry identifies one layout. Never discard nonzero bytes.
    auto layout=[&](bool padded) {
        QList<quint64> starts;
        quint64 at=payloadAt;
        for (const auto &entry : stores) {
            if (padded && at!=align(at)) {
                if (align(at)>quint64(in.size())) return QList<quint64>();
                const auto gap=readVerified(at,align(at)-at);
                if (std::any_of(gap.cbegin(),gap.cend(),[](char c){ return c!=0; }))
                    return QList<quint64>();
                at=align(at);
            }
            if (at>quint64(in.size()) || entry.payloadSize>quint64(in.size())-at)
                return QList<quint64>();
            starts.append(at);
            at+=entry.payloadSize;
        }
        if (at!=quint64(in.size())) {
            if (align(at)!=quint64(in.size())) return QList<quint64>();
            const auto gap=readVerified(at,align(at)-at);
            if (std::any_of(gap.cbegin(),gap.cend(),[](char c){ return c!=0; }))
                return QList<quint64>();
        }
        return starts;
    };
    auto starts=layout(false);
    if (stores.size()>1) {
        const auto padded=layout(true);
        require(starts.isEmpty() || padded.isEmpty() || starts==padded,
            QStringLiteral("Ambiguous FFU store payload alignment"));
        if (starts.isEmpty()) starts=padded;
    }
    require(starts.size()==stores.size(),"MSG_081");
    for (qsizetype i=0;i<stores.size();++i) stores[i].payload=starts.at(i);
    next=stores.last().payload+stores.last().payloadSize;
    require(p.ffuStore>=0 && p.ffuStore<stores.size(),"MSG_081");
    const auto selected=stores.at(p.ffuStore);
    require(p.ffuPe.isEmpty() || (stores.size()==1 && selected.full),"MSG_081");
    require(!verifyCapture || (stores.size()==1 && selected.full && p.ffuPe.isEmpty()),"MSG_081");
    require(selected.full==p.ffuBase.isEmpty(),QStringLiteral("FFU base selection does not match the store"));
    const auto descriptors=readVerified(selected.descriptorsAt,selected.size);
    const quint64 descriptorsSize=selected.size, entries=selected.entries;
    quint64 payloadEnd=selected.payload+selected.payloadSize;
    const quint64 block=selected.block;
    const bool compressed=selected.compression!=0;
    require(imageAt<=payloadAt && payloadAt<=quint64(in.size()) &&
        (compressed || implicitStorePadding || (quint64(in.size())-imageAt)%chunk==0),"MSG_081");
    if (compressed) {
        // Decode only the records needed for each authenticated logical chunk.
        // Bound allocation per record and account for each descriptor once,
        // even if the same data is written to multiple locations.
        codec=selected.compression;
        quint64 pos=0,physical=selected.payload,logical=selected.payload;
        logicalEnd=imageAt+hashedBlocks*chunk;
        for (quint64 i=0;i<entries;++i) {
            require(!cancelled,"MSG_211");
            require(pos+12<=descriptorsSize,"MSG_081");
            const quint64 count=le32(descriptors,pos), length=quint64(le32(descriptors,pos+4))*block;
            const quint64 packed=le32(descriptors,pos+8);
            pos+=12;
            require(count && count<=(descriptorsSize-pos)/8 && length && length<=16*MiB &&
                packed && packed<=length+length/2 && packed<=payloadEnd-physical &&
                logical<=logicalEnd && length<=logicalEnd-logical,"MSG_081");
            packedBlocks.append({logical,physical,length,packed});
            logical+=length;
            physical+=packed;
            pos+=8*count;
        }
        require(physical==payloadEnd && align(logical)==logicalEnd && pos==descriptorsSize,"MSG_081");
        decodedEnd=logical;
        payloadEnd=logical;
    } else require(hashedBlocks==(align(quint64(in.size()))-imageAt)/chunk,"MSG_081");
    auto checkPadding=[&](quint64 end,quint64 paddedEnd) {
        if (end==paddedEnd) return;
        require(!compressed && end<paddedEnd && align(end)==paddedEnd,"MSG_081");
        const auto padding=readVerified(end,paddedEnd-end);
        require(std::all_of(padding.cbegin(),padding.cend(),[](char byte) { return byte==0; }),"MSG_081");
    };
    checkPadding(next,quint64(in.size()));
    if (implicitStorePadding) readVerified(logicalEnd-1,1);
    // A v2 store's declared payload length determines every subsequent
    // offset. Check the descriptor accounting even for unselected stores.
    for (qsizetype i=0;i<stores.size();++i) {
        if (i==p.ffuStore) continue;
        const auto &other=stores.at(i);
        const auto records=readVerified(other.descriptorsAt,other.size);
        quint64 at=0, remaining=other.payloadSize;
        for (quint64 index=0;index<other.entries;++index) {
            require(!cancelled,"MSG_211");
            require(at+8<=other.size,"MSG_081");
            const quint64 locations=le32(records,at), length=le32(records,at+4)*other.block;
            at+=8;
            require(locations && locations<=(other.size-at)/8 && length && length<=remaining,"MSG_081");
            at+=locations*8;
            remaining-=length;
        }
        require(at==other.size,"MSG_081");
        const quint64 end=other.payload+other.payloadSize;
        checkPadding(end-remaining,end);
    }
    require((p.sector==512 || p.sector==4096) && block%p.sector==0 &&
        p.size>0 && p.size%p.sector==0,"MSG_052");
    // Store metadata is optional on older FFUs. Sections repeat in store order.
    int manifestStore=-1;
    bool storeSection=false;
    quint64 minSectors=0;
    bool knownSector=false;
    QByteArray ini=manifest;
    if (ini.startsWith(QByteArray::fromHex("fffe")) || ini.startsWith(QByteArray::fromHex("feff"))) {
        QStringDecoder decoder(QStringDecoder::Utf16,QStringConverter::Flag::Stateless);
        const QString decoded=decoder(ini);
        require(!decoder.hasError(),"MSG_081");
        ini=decoded.toUtf8();
    } else if (ini.startsWith(QByteArray::fromHex("efbbbf"))) ini.remove(0,3);
    while (ini.endsWith('\0')) ini.chop(1);
    require(!ini.contains('\0'),"MSG_081");
    for (auto line : ini.split('\n')) {
        line=line.trimmed();
        if (line.startsWith('[')) {
            storeSection=line.toLower()=="[store]";
            if (storeSection) ++manifestStore;
            continue;
        }
        if (!storeSection || manifestStore!=p.ffuStore) continue;
        const auto equals=line.indexOf('=');
        if (equals<0) continue;
        const auto key=line.left(equals).trimmed().toLower();
        if (key!="sectorsize" && key!="minsectorcount") continue;
        bool valid=false;
        const auto value=line.mid(equals+1).trimmed().toULongLong(&valid);
        require(valid,"MSG_081");
        if (!value) continue;
        if (key=="sectorsize") {
            require(value==p.sector,"MSG_052");
            knownSector=true;
        } else minSectors=qMax(minSectors,value);
    }
    require(minSectors<=quint64(p.size)/p.sector,"MSG_089");
    struct Extent { quint64 from,bytes,index; bool tail; };
    QList<Extent> extents;
    quint64 pos=0, cursor=selected.payload, outputSize=0;
    std::array<QByteArray,2> primaryGpt;
    const std::array<unsigned,2> sectorSizes={512,4096};
    for (quint64 entry=0;entry<entries;entry++) {
        require(!cancelled,"MSG_211");
        require(pos+8<=descriptorsSize,"MSG_081");
        const quint64 count=le32(descriptors,pos), blocks=le32(descriptors,pos+4);
        pos+=8;
        const quint64 bytes=blocks*block;
        if (compressed) pos+=4; // packed size checked when indexing the stream
        require(bytes && pos<=descriptorsSize && count && count<=(descriptorsSize-pos)/8 &&
            bytes<=payloadEnd-cursor,"MSG_081");
        for (quint64 loc=0;loc<count;loc++,pos+=8) {
            if (!(loc%4096)) require(!cancelled,"MSG_211");
            const quint32 method=le32(descriptors,pos);
            const quint64 index=le32(descriptors,pos+4);
            require(method==0 || method==2,"MSG_081");
            if (!method) {
                const auto end=index*block+bytes;
                outputSize=qMax(outputSize,end);
                const quint64 start=index*block;
                for (size_t candidate=0;candidate<sectorSizes.size();++candidate) {
                    const auto sector=sectorSizes[candidate];
                    if (sector<start || sector+92>end) continue;
                    const quint64 relative=sector-start;
                    primaryGpt[candidate]=readVerified(cursor+relative,92);
                }
            }
            extents.append({cursor,bytes,index,method==2});
        }
        cursor+=bytes;
    }
    checkPadding(cursor,payloadEnd);
    require(pos==descriptorsSize,"MSG_081");
    QFile out(disk);
    if (!selected.full) {
        require(outputSize<=quint64(p.size),"MSG_089");
        outputSize=p.size;
        const auto checks=readVerified(selected.descriptorsAt-selected.checkSize,selected.checkSize);
        require(out.open(QIODevice::ReadWrite|QIODevice::NewOnly),"MSG_065");
        stageFfuBase(p,out,checks,selected.checks);
        for (size_t i=0;i<sectorSizes.size();++i) {
            if (!primaryGpt[i].isEmpty()) continue;
            require(out.seek(sectorSizes[i]),"MSG_064");
            primaryGpt[i]=out.read(92);
        }
    }
    // A full FFU can write a preliminary and a final GPT to the same LBAs.
    quint64 gptSize=0, lastUsable=0, backupSectors=0;
    for (size_t candidate=0;candidate<sectorSizes.size();++candidate) {
        const auto &gpt=primaryGpt[candidate];
        const auto sector=sectorSizes[candidate];
        if (!gpt.startsWith("EFI PART") || le64(gpt,24)!=1) continue;
        require(sector==p.sector,"MSG_052");
        require(le32(gpt,12)>=92 && le32(gpt,12)<=sector,"MSG_081");
        const quint64 last=le64(gpt,32);
        require(last<quint64(std::numeric_limits<qint64>::max())/sector,"MSG_089");
        gptSize=(last+1)*sector;
        lastUsable=le64(gpt,48);
        const quint64 entryBytes=quint64(le32(gpt,80))*le32(gpt,84);
        require(entryBytes>=128 && entryBytes<=64*MiB && lastUsable<last,"MSG_081");
        backupSectors=1+(entryBytes+sector-1)/sector;
        knownSector=true;
    }
    auto verifyAll=[&] {
        for (quint64 i=0;i<hashedBlocks;++i) {
            const auto at=imageAt+i*chunk;
            readVerified(at,qMin(chunk,logicalEnd-at));
        }
    };
    if (verifyCapture) {
        require(knownSector && gptSize,"MSG_052");
        verifyAll();
        if (captureIdentity) {
            require(!catalogSize && header==32,"FFU: cannot replace an existing catalog");
            finishFfuExport(in,security,hashes,captureIdentity);
        }
        return;
    }
    if (!p.ffuPe.isEmpty()) {
        require(catalogSize,QStringLiteral("DISM requires a signed FFU catalog"));
        require(knownSector && QFileInfo(disk).fileName()=="disk.img","MSG_052");
        verifyAll();
        in.close();
        applyFfuInWinPe(p,snapshot.fileName(),disk);
        return;
    }
    require(outputSize>0 && (!gptSize || gptSize>=outputSize),"MSG_081");
    const bool hasTail=std::any_of(extents.cbegin(),extents.cend(),[](const Extent &extent) {
        return extent.tail;
    });
    // Place end-relative blocks at the original end before repairing GPT.
    // This preserves all authenticated payload bytes during reconstruction.
    require(knownSector || (selected.full && p.sector==512),"MSG_052");
    require(selected.full || !gptSize || gptSize==outputSize,"MSG_089");
    require(!selected.full || !hasTail || gptSize || (minSectors && (selected.localBackup || minSectors==quint64(p.size)/p.sector)),
        "MSG_089");
    if (gptSize) outputSize=gptSize;
    else if (hasTail && selected.full) {
        const quint64 originalSize=minSectors*p.sector;
        require(outputSize<=originalSize,"MSG_081");
        outputSize=originalSize;
    }
    else outputSize=qMax(outputSize,minSectors*p.sector);
    const quint64 targetSize=p.size;
    const bool shrink=outputSize>targetSize;
    require(!shrink || (gptSize && minSectors && targetSize/p.sector>backupSectors),"MSG_089");
    const quint64 newBackup=shrink?targetSize-backupSectors*p.sector:0;
    require(!shrink || (backupSectors<gptSize/p.sector &&
        lastUsable<gptSize/p.sector-backupSectors),"MSG_081");
    const quint64 oldBackup=shrink?gptSize-backupSectors*p.sector:0;
    auto location=[&](const Extent &extent) {
        const auto distance=extent.index*block;
        return extent.tail?outputSize-distance-extent.bytes:distance;
    };
    for (const auto &extent : extents)
        require(!extent.tail || extent.index*block+extent.bytes<=outputSize,"MSG_081");
    if (selected.full)
        require(out.open(QIODevice::ReadWrite|QIODevice::NewOnly) && out.resize(outputSize),"MSG_065");
    for (const auto &extent : extents) {
        const quint64 offset=location(extent);
        require(out.seek(offset),"MSG_065");
        for (quint64 n=0;n<extent.bytes;n+=chunk) {
            require(!cancelled,"MSG_211");
            const quint64 count=qMin(chunk,extent.bytes-n);
            const auto bytes=readVerified(extent.from+n,count);
            require(out.write(bytes)==qint64(count),"MSG_065");
        }
    }
    require(out.flush(),"MSG_065");
    require(out.seek(0),"MSG_064");
    const auto mbr=out.read(512);
    require(mbr.size()==512,"MSG_064");
    if (le16(mbr,510)==0xaa55) {
        bool protective=false, otherPartition=false;
        for (int entry=0;entry<4;++entry) {
            const quint8 type=mbr[450+16*entry];
            if (type==0xee) protective=true;
            else if (type) otherPartition=true;
        }
        require(!protective || gptSize,"MSG_081");
        require(!protective || !otherPartition || gptSize==targetSize,
            QStringLiteral("FFU with a hybrid MBR requires its original disk size"));
    }
    if (!selected.full && !gptSize) {
        require(out.seek(p.sector) && out.read(8)!="EFI PART","MSG_081");
        if (le16(mbr,510)==0xaa55)
            run("/usr/sbin/sfdisk",{"--sector-size",QString::number(p.sector),"--verify",disk});
    }
    QByteArray originalTable;
    if (gptSize) {
        const auto &expected=primaryGpt[p.sector==4096?1:0];
        require(out.seek(p.sector) && out.read(expected.size())==expected,"MSG_081");
        if (gptSize!=targetSize) originalTable=ffuGptIdentity(out,p.sector);
        run("/usr/sbin/sfdisk",{"--sector-size",QString::number(p.sector),"--verify",disk});
    }
    if (shrink) {
        // Check the final bytes, including the result of overlapping writes.
        // Ranges with no write descriptor are sparse zeroes in the new file.
        for (const auto &extent : extents) {
            quint64 pos=qMax(newBackup,location(extent));
            const quint64 end=qMin(oldBackup,location(extent)+extent.bytes);
            if (pos>=end) continue;
            require(out.seek(pos),"MSG_064");
            while (pos<end) {
                require(!cancelled,"MSG_211");
                const auto count=qMin(chunk,end-pos);
                const auto bytes=out.read(count);
                require(bytes.size()==qint64(count),"MSG_064");
                require(std::all_of(bytes.cbegin(),bytes.cend(),[](char byte) { return byte==0; }),
                    QStringLiteral("FFU contains data beyond the smaller target's usable sectors"));
                pos+=count;
            }
        }
        // Only the old backup GPT array and header may be removed.
        require(out.seek(gptSize-p.sector),"MSG_064");
        const auto backup=out.read(92);
        require(backup.size()==92 && backup.startsWith("EFI PART") &&
            le64(backup,72)==oldBackup/p.sector,"MSG_081");
        // Check the original table before reconstructing it at the new size.
        // sfdisk preserves partition offsets, types, UUIDs, labels and flags
        // and rejects partitions outside the new usable range.
        out.close();
        const QStringList geometry={"--sector-size",QString::number(p.sector)};
        const auto table=disk+".gpt";
        run("/usr/sbin/sfdisk",geometry+QStringList{"--dump",disk},{},table,4*MiB);
        QFile dump(table);
        require(dump.open(QIODevice::ReadOnly) && dump.size()<=4*MiB,"MSG_081");
        QByteArray script;
        for (const auto &line : dump.readAll().split('\n')) {
            if (line.startsWith("last-lba:") || line.startsWith("device:")) continue;
            script+=line+'\n';
        }
        require(out.open(QIODevice::ReadWrite) && out.resize(p.size),"MSG_065");
        out.close();
        run("/usr/sbin/sfdisk",geometry+QStringList{"--no-reread","--no-tell-kernel",
            "--wipe","never","--wipe-partitions","never",disk},script);
        run("/usr/sbin/sfdisk",geometry+QStringList{"--verify",disk});
    } else if (gptSize && gptSize<targetSize) {
        // Relocate only the verified GPT. Partition boundaries and contents
        // retain their original LBAs. Never resize an existing filesystem.
        const QStringList geometry={"--sector-size",QString::number(p.sector)};
        require(out.resize(p.size) && out.flush(),"MSG_065");
        out.close();
        run("/usr/sbin/sfdisk",geometry+QStringList{"--no-reread","--no-tell-kernel",
            "--relocate","gpt-bak-std",disk});
        run("/usr/sbin/sfdisk",geometry+QStringList{"--verify",disk});
    } else if (!gptSize && outputSize<targetSize) {
        // Replace stale data at the end of a larger disk, including an old GPT.
        require(out.resize(p.size) && out.flush(),"MSG_065");
    }
    if (!originalTable.isEmpty()) {
        require(out.open(QIODevice::ReadOnly|QIODevice::ExistingOnly) && out.size()==p.size,"MSG_064");
        require(ffuGptIdentity(out,p.sector)==originalTable,
            QStringLiteral("FFU GPT relocation changed the disk ID or partition entries"));
    }
}


// A local backup is deliberately unsigned. Use the standard v1 full-store
// structure and SHA-256 table so that restore verifies every exported chunk.
inline void exportFfu(const QString &raw,const QString &destination,unsigned sector,
                      const FfuIdentity *identity=nullptr)
{
    require(sector==512 || sector==4096,"MSG_081");
    QFile source(raw);
    require(source.open(QIODevice::ReadOnly) && source.size()>=MiB &&
        source.size()%sector==0,"MSG_064");
    const quint64 diskSize=source.size();
    quint64 chunk=128*1024;
    while (chunk<4*MiB && (diskSize+chunk-1)/chunk+2>ffuMaxHashes) chunk*=2;
    const quint64 blocks=diskSize/chunk;
    const bool tail=diskSize%chunk!=0;
    require(blocks && blocks+tail+2<=ffuMaxHashes,"MSG_089");
    auto align=[&](quint64 n) { return (n+chunk-1)&~(chunk-1); };
    auto put16=[](QByteArray &bytes,int pos,quint16 n) { qToLittleEndian(n,bytes.data()+pos); };
    auto put32=[](QByteArray &bytes,int pos,quint32 n) { qToLittleEndian(n,bytes.data()+pos); };
    QByteArray manifest="[FullFlash]\r\nPlatformId = Fuscus.USB.Backup\r\n"
        "OSVersion = 0.0.0.0\r\n\r\n[Store]\r\nSectorSize = "+
        QByteArray::number(sector)+"\r\nMinSectorCount = "+
        QByteArray::number(diskSize/sector)+"\r\n";
    QByteArray image(24,0);
    image.replace(4,12,"ImageFlash  ");
    put32(image,0,24);
    put32(image,16,manifest.size());
    put32(image,20,chunk/1024);
    image+=manifest;
    image.append(QByteArray(align(image.size())-image.size(),0));
    QByteArray store(tail?280:264,0);
    put32(store,0,0);
    put16(store,4,1);
    put16(store,8,2);
    store.replace(12,sizeof ffuBackupPlatform,QByteArray(ffuBackupPlatform,sizeof ffuBackupPlatform));
    put32(store,204,chunk);
    put32(store,208,tail?2:1);
    put32(store,212,tail?32:16);
    put32(store,248,1);
    put32(store,252,blocks);
    if (tail) {
        // The last descriptor writes a full chunk ending at the original disk's
        // last sector. Its overlap contains the same bytes as the first extent.
        put32(store,264,1);
        put32(store,268,1);
        put32(store,272,2);
    }
    store.append(QByteArray(align(store.size())-store.size(),0));
    QByteArray security(32,0);
    security.replace(4,12,"SignedImage ");
    put32(security,0,32);
    put32(security,16,chunk/1024);
    put32(security,20,0x800c);
    const quint64 count=(image.size()+store.size())/chunk+blocks+tail;
    require(count<=ffuMaxHashes,"MSG_089");
    put32(security,28,count*32);
    const quint64 imageAt=align(security.size()+count*32);
    QFile output(destination);
    require(output.open(QIODevice::NewOnly|QIODevice::ReadWrite) && output.write(security)==security.size() &&
        output.seek(imageAt),"MSG_065");
    QByteArray hashes;
    hashes.reserve(count*32);
    auto append=[&](const QByteArray &data) {
        require(data.size()%chunk==0 && output.write(data)==data.size(),"MSG_065");
        for (qsizetype pos=0;pos<data.size();pos+=chunk)
            hashes+=QCryptographicHash::hash(QByteArrayView(data).sliced(pos,chunk),QCryptographicHash::Sha256);
    };
    append(image);
    append(store);
    for (quint64 block=0;block<blocks;++block) {
        require(!cancelled,"MSG_211");
        const auto data=source.read(chunk);
        require(data.size()==qint64(chunk),"MSG_064");
        append(data);
    }
    if (tail) {
        require(!cancelled,"MSG_211");
        require(source.seek(diskSize-chunk),"MSG_064");
        const auto data=source.read(chunk);
        require(data.size()==qint64(chunk),"MSG_064");
        append(data);
    }
    require(!cancelled,"MSG_211");
    require(quint64(hashes.size())==count*32,"MSG_081");
    finishFfuExport(output,security,hashes,identity);
}


inline void captureOptimizedFfu(const QString &raw,const QString &out,unsigned sector,
                                const QString &peIso,int partition,const FfuIdentity *identity=nullptr)
{
    Plan p;
    p.sector=sector;
    p.size=QFileInfo(raw).size();
    p.ffuPe=peIso;
    QFile original(raw);
    require(QFileInfo(raw).fileName()=="disk.img" && original.open(QIODevice::ReadOnly) &&
        original.seek(sector) && original.read(8)=="EFI PART","FFU: GPT required");
    ffuGptIdentity(original,sector);
    original.close();
    run("/usr/sbin/sfdisk",{"--sector-size",QString::number(sector),"--verify",raw});
    applyFfuInWinPe(p,out,raw,partition);
    p.ffuPe.clear();
    p.input=out;
    p.allowUnsignedFfu=true; // Local capture only. Existing catalogs are always verified.
    expandFfu(p,{},true,identity);
}
