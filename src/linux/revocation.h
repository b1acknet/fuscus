// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from src/hash.c, © Pete Batard, and U-Boot efi_image_loader.c.
// Included by media.h in namespace Media.
namespace Revocation {
#include "../db.h"

inline QString revokedSbat(const QByteArray &section,const QByteArray &level=db_sbat_level_txt)
{
    QHash<QByteArray,uint> minimum;
    for (const auto &row : level.split('\n')) {
        const auto fields=row.split(',');
        if (fields.size()>=2) minimum.insert(fields[0],fields[1].toUInt(nullptr,0));
    }
    for (const auto &row : section.split('\0').first().split('\n')) {
        const auto fields=row.split(',');
        if (fields.size()<2) continue;
        const uint generation=fields[1].toUInt();
        if (generation && generation<minimum.value(fields[0]))
            return QString::fromLatin1(fields[0])+" "+QString::number(generation);
    }
    return {};
}

// EFI_SIGNATURE_LIST records. efivarfs exposes a 4-byte attributes prefix,
// whereas a signed update starts with EFI_VARIABLE_AUTHENTICATION_2.
inline QSet<QByteArray> dbxHashes(const QByteArray &db,bool update)
{
    static const QHash<QByteArray,int> sizes{
        {QByteArray::fromHex("12a56c8210cfc94ab187be01496631bd"),20},
        {QByteArray::fromHex("33526e0b5ca6c9449407d9ab83bfc8bd"),28},
        {QByteArray::fromHex("2616c4c14c509240aca941f936934328"),32},
        {QByteArray::fromHex("07533effd09fc94885f18ad56c701e01"),48},
        {QByteArray::fromHex("ae0f3e09c4a6504f9f1bd41e2b89c19a"),64}
    };
    QSet<QByteArray> hashes;
    if (db.size()<28) return hashes;
    qint64 pos=update ? 16LL+le32(db,16) : 4;
    while (pos+28<=db.size()) {
        const qint64 size=le32(db,pos+16), header=le32(db,pos+20), stride=le32(db,pos+24);
        if (size<28+header || size>db.size()-pos || stride<16) break;
        const int digestSize=sizes.value(db.mid(pos,16));
        if (digestSize && stride==16+digestSize && (size-28-header)%stride==0) {
            for (auto off=pos+28+header;off+stride<=pos+size;off+=stride)
                hashes.insert(db.mid(off+16,digestSize));
        }
        pos+=size;
    }
    return hashes;
}

inline QString referenceDbxCache()
{
    return QStandardPaths::writableLocation(QStandardPaths::CacheLocation)+"/dbx";
}

inline bool validReferenceDbx(const QByteArray &bytes)
{
    static const auto pkcs7=QByteArray::fromHex("9dd2af4adf68ee498aa9347d375665a7");
    if (bytes.size()<40 || bytes.size()>16*MiB || le16(bytes,20)!=0x0200 ||
        le16(bytes,22)!=0x0ef1 || bytes.mid(24,16)!=pkcs7) return false;
    const qint64 certSize=le32(bytes,16);
    qint64 cursor=16+certSize;
    if (certSize<=24 || cursor>=bytes.size()) return false;
    const auto *cert=reinterpret_cast<const unsigned char *>(bytes.constData()+40);
    const auto *end=reinterpret_cast<const unsigned char *>(bytes.constData()+cursor);
    // .efiauth2 files hold a bare PKCS7 SignedData, without ContentInfo.
    std::unique_ptr<PKCS7_SIGNED,decltype(&PKCS7_SIGNED_free)> parsed(
        d2i_PKCS7_SIGNED(nullptr,&cert,certSize-24),PKCS7_SIGNED_free);
    if (!parsed || cert!=end || !parsed->contents ||
        OBJ_obj2nid(parsed->contents->type)!=NID_pkcs7_data ||
        !parsed->signer_info || sk_PKCS7_SIGNER_INFO_num(parsed->signer_info)<=0 ||
        !parsed->cert || sk_X509_num(parsed->cert)<=0) return false;
    while (cursor+28<=bytes.size()) {
        const qint64 total=le32(bytes,cursor+16), header=le32(bytes,cursor+20), stride=le32(bytes,cursor+24);
        if (total>bytes.size()-cursor || total<28+header || stride<=16 ||
            total==28+header || (total-28-header)%stride) return false;
        cursor+=total;
    }
    return cursor==bytes.size();
}

// PE256Buffer and efi_image_parse. Do not hash the checksum, certificate
// directory entry or the trailing Authenticode certificate table.
inline QByteArray pe256(const QByteArray &data,QByteArray &sbat,
                        QCryptographicHash::Algorithm algorithm=QCryptographicHash::Sha256)
{
    sbat.clear();
    if (data.size()<1024 || data.size()>64*MiB || !data.startsWith("MZ")) return {};
    const qint64 pe=le32(data,60), opt=pe+24;
    if (opt+2>data.size() || le32(data,pe)!=0x4550) return {};
    const int magic=le16(data,opt);
    if (magic!=0x20b && magic!=0x10b) return {};
    const qint64 cert=opt+(magic==0x20b?144:128);
    const qint64 table=opt+le16(data,pe+20), count=le16(data,pe+6);
    if (table<cert+8 || table+count*40>data.size() || le32(data,cert-36)<5) return {};
    const qint64 certOffset=le32(data,cert), certSize=le32(data,cert+4);
    const qint64 certPos=certSize?certOffset:data.size();
    const qint64 headers=le32(data,opt+60), align=le32(data,opt+36);
    if ((certSize && (certSize<8 || certPos+certSize!=data.size())) ||
        (!certSize && certOffset) || headers>certPos ||
        headers<table+count*40 || !align || (align&(align-1))) return {};
    QList<QPair<qint64,qint64>> ranges;
    QByteArray section;
    for (int i=0;i<count;i++) {
        const qint64 off=table+i*40;
        const qint64 raw=le32(data,off+16), start=le32(data,off+20);
        if (!raw) continue;
        const qint64 length=(raw+align-1)&~(align-1);
        if (start<headers || start+length>certPos) return {};
        ranges.append({start,length});
        if (data.mid(off,8)==QByteArray(".sbat\0\0\0",8) && raw<=MiB)
            section=data.mid(start,raw);
    }
    std::sort(ranges.begin(),ranges.end());
    QCryptographicHash hash(algorithm);
    auto add=[&](qint64 start,qint64 length) {
        hash.addData(QByteArrayView(data.constData()+start,length));
    };
    add(0,opt+64);
    add(opt+68,cert-opt-68);
    add(cert+8,headers-cert-8);
    qint64 hashed=headers,last=headers;
    for (const auto &range : ranges) {
        if (range.first<last) return {};
        add(range.first,range.second);
        hashed+=range.second;
        last=range.first+range.second;
    }
    if (hashed<certPos) add(hashed,certPos-hashed);
    sbat=section;
    return hash.result();
}

// IsRevokedBySvn / FindResourceRva. Called only after the signed PE layout
// has been checked by pe256. Resource entries use RVAs, not file offsets.
inline bool revokedSvn(const QByteArray &data)
{
    const qint64 pe=le32(data,60), opt=pe+24;
    const qint64 table=opt+le16(data,pe+20), count=le16(data,pe+6);
    const qint64 directory=opt+(le16(data,opt)==0x20b?112:96)+16;
    auto physical=[&](qint64 rva,qint64 bytes)->qint64 {
        for (int i=0;i<count;i++) {
            qint64 pos=table+i*40;
            qint64 delta=rva-le32(data,pos+12);
            if (delta>=0 && delta+bytes<=le32(data,pos+16)) return le32(data,pos+20)+delta;
        }
        return -1;
    };
    const qint64 length=le32(data,directory+4);
    if (length<16) return false;
    const qint64 root=physical(le32(data,directory),length);
    if (root<0 || root+length>data.size()) return false;
    QHash<QString,uint> minimum;
    for (const auto &line : QByteArray(db_sbat_level_txt).split('\n')) {
        auto fields=line.split(',');
        if (fields.size()==2 && fields[0]==fields[0].toUpper())
            minimum.insert(QString::fromLatin1(fields[0]),fields[1].toUInt(nullptr,0));
    }
    int budget=65536;
    std::function<bool(qint64,int,uint)> walk=[&](qint64 pos,int depth,uint limit) {
        if (depth>4 || pos+16>length || budget<=0) return false;
        const int entries=le16(data,root+pos+12)+le16(data,root+pos+14);
        if (pos+16+8LL*entries>length) return false;
        for (int i=0;i<entries && --budget>0;i++) {
            const qint64 entry=root+pos+16+i*8;
            const quint32 name=le32(data,entry), child=le32(data,entry+4);
            uint need=limit;
            if (name&0x80000000u) {
                qint64 off=name&0x7fffffffu;
                if (off==0 || off+2>length) continue;
                int chars=le16(data,root+off);
                if (chars>128 || off+2+chars*2>length) continue;
                QString key;
                for (int c=0;c<chars;c++) key+=QChar(le16(data,root+off+2+c*2));
                need=minimum.value(key,limit);
            }
            if (child&0x80000000u) {
                const quint32 offset=child&0x7fffffffu;
                if (offset==0) continue;
                if (walk(offset,depth+1,need)) return true;
            } else if (need && qint64(child)+16<=length && le32(data,root+child+4)==4) {
                auto off=physical(le32(data,root+child),4);
                if (off>=0 && off+4<=data.size() && le32(data,off)<need) return true;
            }
        }
        return false;
    };
    return walk(0,0,0);
}

inline QString bundledDbxName(const QByteArray &data)
{
    const qint64 pe=le32(data,60);
    if (pe<64 || pe+6>data.size()) return {};
    switch (le16(data,pe+4)) {
    case 0x014c: return "ia32";
    case 0x8664: return "x64";
    case 0x01c0:
    case 0x01c2:
    case 0x01c4: return "arm";
    case 0xaa64: return "aarch64";
    case 0x0200: return "ia64";
    case 0x5064: return "riscv64";
    case 0x6264: return "loongarch64";
    default: return {};
    }
}

#include "authenticode-time.h"
#include "dbx-certificates.h"
#include "ffu-catalog.h"

inline QStringList scan(const QString &path,const QByteArray &listing,bool standalone=false,
                        QStringList *trustDiagnostics=nullptr,const QMap<QString,QByteArray> &embedded={})
{
    QStringList warnings;
    auto firmwareVariable=[](const QString &name) {
        QFile variable("/sys/firmware/efi/efivars/"+name+"-d719b2cb-3d3a-4596-a3bc-dad00e67656f");
        if (!variable.open(QIODevice::ReadOnly)) return QByteArray();
        const auto data=variable.read(16*MiB+1);
        if (variable.error()!=QFileDevice::NoError || data.size()>16*MiB) return QByteArray();
        return data;
    };
    const auto forbidden=firmwareVariable("dbx"), permitted=firmwareVariable("db");
    if (forbidden.isEmpty() && trustDiagnostics)
        *trustDiagnostics<<"UEFI: firmware dbx unavailable, only reference revocations can be checked";
    const auto dbx=dbxHashes(forbidden,false), allowedHashes=dbxHashes(permitted,false);
    CertificateRevocations localCertificates,authorized,timestampAuthorities;
    localCertificates.add(forbidden,false);
    authorized.add(permitted,false);
    timestampAuthorities.add(firmwareVariable("dbt"),false);
    const auto &allow=authorized.certificates;
    const auto &timestamps=timestampAuthorities.certificates;
    QHash<QString,QSet<QByteArray>> bundled;
    QHash<QString,CertificateRevocations> bundledCertificates;
    const auto appdir=qEnvironmentVariable("FUSCUS_APPDIR");
    const QString sourceDbx=QCoreApplication::applicationDirPath()+"/res/dbx";
    const QString directory=QDir(sourceDbx).exists()?sourceDbx:
        appdir+"/usr/share/fuscus/dbx";
    auto check=[&](const QString &name,const QByteArray &data) {
        QByteArray sbat;
        const auto hash=pe256(data,sbat);
        if (hash.isEmpty()) {
            if (trustDiagnostics) *trustDiagnostics<<name+" (EFI signature layout could not be verified)";
            return;
        }
        const auto arch=bundledDbxName(data);
        if (!arch.isEmpty() && !bundled.contains(arch)) {
            auto &hashes=bundled[arch];
            auto &certificates=bundledCertificates[arch];
            certificates.merge(localCertificates);
            for (const auto &location : {directory,referenceDbxCache()}) {
                QFile update(location+"/dbx_"+arch+".efiauth2");
                if (!update.open(QIODevice::ReadOnly) || update.size()>16*MiB) continue;
                const auto bytes=update.readAll();
                if (location==referenceDbxCache() && !validReferenceDbx(bytes)) continue;
                hashes.unite(dbxHashes(bytes,true));
                certificates.add(bytes,true);
            }
        }
        const auto &reference=bundled[arch];
        bool localMatch=dbx.contains(hash), referenceMatch=reference.contains(hash);
        bool hashAllowed=allowedHashes.contains(hash);
        using Hash=QCryptographicHash;
        const QPair<Hash::Algorithm,int> alternatives[]={
            {Hash::Sha1,20},{Hash::Sha224,28},{Hash::Sha384,48},{Hash::Sha512,64}
        };
        for (const auto &[algorithm,size] : alternatives) {
            if (localMatch) break;
            auto hasSize=[size](const QByteArray &digest) { return digest.size()==size; };
            const bool local=std::any_of(dbx.cbegin(),dbx.cend(),hasSize);
            const bool bundledSize=!referenceMatch && std::any_of(reference.cbegin(),reference.cend(),hasSize);
            const bool allowSize=!hashAllowed && std::any_of(allowedHashes.cbegin(),allowedHashes.cend(),hasSize);
            if (!local && !bundledSize && !allowSize) continue;
            QByteArray ignored;
            const auto digest=pe256(data,ignored,algorithm);
            hashAllowed|=allowSize && allowedHashes.contains(digest);
            localMatch=local && dbx.contains(digest);
            referenceMatch|=bundledSize && reference.contains(digest);
        }
        if (localMatch) warnings<<name+" (UEFI DBX)";
        else if (referenceMatch) warnings<<name+" (reference UEFI DBX)";
        bool trusted=false,incomplete=false;
        const auto dbForArch=bundledCertificates.constFind(arch);
        const auto &certificates=dbForArch==bundledCertificates.cend()?localCertificates:dbForArch.value();
        QString reason;
        const int cert=certificates.scan(data,hash,timestamps,&allow,&trusted,&incomplete,&reason);
        if (incomplete && trustDiagnostics)
            *trustDiagnostics<<name+" (incomplete Authenticode signature or certificate chain scan)";
        if (!trusted && trustDiagnostics) {
            if (hashAllowed && !localMatch && !referenceMatch && !cert)
                *trustDiagnostics<<name+" (image hash in firmware db, signer trust not established)";
            else if (!reason.isEmpty()) *trustDiagnostics<<name+" (firmware db: "+reason+")";
            else *trustDiagnostics<<name+(allow.isEmpty()?" (firmware db has no readable X.509 trust anchors)":
                " (Authenticode signer trust could not be established from firmware db)");
        }
        if (cert==2) warnings<<name+" (UEFI DBX X.509)";
        if (cert==1) warnings<<name+" (UEFI DBX certificate hash)";
        if (revokedSvn(data)) warnings<<name+" (Windows SVN)";
        const auto product=revokedSbat(sbat);
        if (!product.isEmpty()) warnings<<name+" (Linux SBAT, "+product+")";
    };
    for (auto it=embedded.cbegin();it!=embedded.cend();++it)
        if (it.key().endsWith(".efi")) check("FAT/"+it.key(),it.value());
    if (standalone) {
        QFile f(path);
        if (f.open(QIODevice::ReadOnly) && f.size()<=64*MiB) check(QFileInfo(path).fileName(),f.readAll());
        else if (trustDiagnostics) *trustDiagnostics<<QFileInfo(path).fileName()+" (EFI file cannot be read or exceeds 64 MiB)";
        return warnings;
    }
    // Check fallback names first, then vendor paths (including OEM tools).
    // The ISO reader never materializes these names on the host.
    QStringList candidates;
    for (QString arch : {"x64","ia32","aa64","arm","riscv64","loongarch64"})
        for (QString prefix : {"boot","grub","mm","shim","fb"}) {
            const QString name="efi/boot/"+prefix+arch+".efi";
            if (listing.contains(" "+name.toLatin1())) candidates<<name;
        }
    static const QRegularExpression member(
        R"(^\s*(?:\S+\s+){5}((?:[^/\\\r\n]+/){0,16}[^/\\\r\n]+\.efi)$)",
        QRegularExpression::CaseInsensitiveOption);
    for (const auto &line : listing.split('\n')) {
        if (!line.trimmed().toLower().endsWith(".efi")) continue;
        const auto name=member.match(QString::fromUtf8(line).trimmed()).captured(1).toLower();
        if (name.isEmpty() || name.contains("../") || candidates.contains(name)) continue;
        if (candidates.size()>=128) {
            if (trustDiagnostics) *trustDiagnostics<<"EFI: file count limit reached, scan incomplete";
            break;
        }
        candidates<<name;
    }
    qint64 remaining=512*MiB;
    for (const auto &name : candidates) {
        if (cancelled) break;
        QList<QPair<qint64,qint64>> spans;
        QByteArray data;
        qint64 size=0;
        if (isoExtents(path,name,spans,&size) && size>0 && size<=64*MiB && size<=remaining &&
            isoRead(path,spans,0,size,data)) {
            remaining-=size;
            check(name,data);
        } else if (trustDiagnostics) *trustDiagnostics<<name+" (EFI file could not be read or scan limit exceeded)";
    }
    return warnings;
}
}
