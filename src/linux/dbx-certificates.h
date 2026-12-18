// SPDX-License-Identifier: GPL-3.0-or-later
// Included in Media::Revocation after the PE and DBX readers.
struct CertificateRevocations {
    QSet<QByteArray> certificates;
    QHash<QByteArray,QDateTime> tbs256,tbs384,tbs512;

    static QDateTime efiTime(const QByteArray &bytes,qint64 off)
    {
        const auto value=[&](int i) { return quint8(bytes.at(off+i)); };
        const qint16 timezone=qint16(le16(bytes,off+12));
        if (timezone < -1440 || timezone > 1440 || le32(bytes,off+8)>=1000000000u ||
            le16(bytes,off)<1900 || le16(bytes,off)>9999) return {};
        const auto date=QDateTime(QDate(le16(bytes,off),value(2),value(3)),
            QTime(value(4),value(5),value(6),le32(bytes,off+8)/1000000),Qt::UTC);
        // EFI_TIME defines local time as UTC minus TimeZone.
        return date.addSecs(60*timezone);
    }

    static void addHash(QHash<QByteArray,QDateTime> &records,const QByteArray &hash,
                        const QDateTime &from)
    {
        const auto previous=records.constFind(hash);
        if (previous==records.cend() || (previous->isValid() &&
            (!from.isValid() || from<*previous))) records.insert(hash,from);
    }

    void add(const QByteArray &bytes,bool update)
    {
        if (bytes.size()<28) return;
        const auto x509=QByteArray::fromHex("a159c0a5e494a74a87b5ab155c2bf072");
        const auto sha256=QByteArray::fromHex("92a4d23bc0967940b420fcf98ef103ed");
        const auto sha384=QByteArray::fromHex("6e876670c280e64eaad228b349a6865b");
        const auto sha512=QByteArray::fromHex("63bf6d440225da4cbcfa2465d2b0fe9d");
        qint64 pos=update?16LL+le32(bytes,16):4;
        while (pos+28<=bytes.size()) {
            const qint64 size=le32(bytes,pos+16),header=le32(bytes,pos+20),stride=le32(bytes,pos+24);
            if (size<28+header || size>bytes.size()-pos || stride<=16) break;
            const auto type=bytes.mid(pos,16);
            for (auto entry=pos+28+header;entry+stride<=pos+size;entry+=stride) {
                const auto off=entry+16;
                if (type==x509) certificates.insert(bytes.mid(off,stride-16));
                if (type==sha256 && stride==64) addHash(tbs256,bytes.mid(off,32),efiTime(bytes,off+32));
                if (type==sha384 && stride==80) addHash(tbs384,bytes.mid(off,48),efiTime(bytes,off+48));
                if (type==sha512 && stride==96) addHash(tbs512,bytes.mid(off,64),efiTime(bytes,off+64));
            }
            pos+=size;
        }
    }

    void merge(const CertificateRevocations &source)
    {
        certificates.unite(source.certificates);
        auto combine=[](auto &entries,const auto &extra) {
            for (auto it=extra.cbegin();it!=extra.cend();++it)
                addHash(entries,it.key(),it.value());
        };
        combine(tbs256,source.tbs256);
        combine(tbs384,source.tbs384);
        combine(tbs512,source.tbs512);
    }

    int matches(X509 *cert,const QDateTime &timestamp) const
    {
        auto encoded=[cert](bool tbs) {
            const int size=tbs?i2d_re_X509_tbs(cert,nullptr):i2d_X509(cert,nullptr);
            if (size<=0 || size>4*MiB) return QByteArray();
            QByteArray result(size,Qt::Uninitialized);
            auto *out=reinterpret_cast<unsigned char *>(result.data());
            const int written=tbs?i2d_re_X509_tbs(cert,&out):i2d_X509(cert,&out);
            return written==size?result:QByteArray();
        };
        if (!certificates.isEmpty() && certificates.contains(encoded(false))) return 2;
        if (tbs256.isEmpty() && tbs384.isEmpty() && tbs512.isEmpty()) return 0;
        const auto tbs=encoded(true);
        if (tbs.isEmpty()) return 0;
        const auto hash=[&](auto algorithm) { return QCryptographicHash::hash(tbs,algorithm); };
        const auto revoked=[&](const auto &records,auto algorithm) {
            const auto it=records.constFind(hash(algorithm));
            return it!=records.cend() && (!timestamp.isValid() || !it->isValid() || timestamp>=*it);
        };
        if (revoked(tbs256,QCryptographicHash::Sha256) ||
            revoked(tbs384,QCryptographicHash::Sha384) ||
            revoked(tbs512,QCryptographicHash::Sha512)) return 1;
        return 0;
    }

    int scan(const QByteArray &data,const QByteArray &imageHash,const QSet<QByteArray> &timestamps,
             const QSet<QByteArray> *allow=nullptr,bool *trusted=nullptr,bool *incomplete=nullptr,
             QString *reason=nullptr) const
    {
        if (!trusted && certificates.isEmpty() && tbs256.isEmpty() && tbs384.isEmpty() && tbs512.isEmpty()) return 0;
        QHash<int,QByteArray> imageHashes{{QCryptographicHash::Sha256,imageHash}};
        auto boundToImage=[&](const QByteArray &content) {
            using Hash=QCryptographicHash;
            const QPair<Hash::Algorithm,const char *> algorithms[]={
                {Hash::Sha256,"2.16.840.1.101.3.4.2.1"}, {Hash::Sha384,"2.16.840.1.101.3.4.2.2"},
                {Hash::Sha512,"2.16.840.1.101.3.4.2.3"}, {Hash::Sha1,"1.3.14.3.2.26"}};
            for (const auto &[algorithm,oid] : algorithms) {
                if (!imageHashes.contains(algorithm)) {
                    QByteArray sbat;
                    imageHashes.insert(algorithm,pe256(data,sbat,algorithm));
                }
                if (indirectDigest(content,imageHashes.value(algorithm),oid)) return true;
            }
            return false;
        };
        const qint64 opt=qint64(le32(data,60))+24;
        if (opt+2>data.size()) return 0;
        const auto directory=opt+(le16(data,opt)==0x20b?144:128);
        if (directory+8>data.size()) return 0;
        qint64 pos=le32(data,directory);
        const qint64 end=pos+le32(data,directory+4);
        if (pos<opt || end>data.size()) return 0;
        int result=0;
        int budget=64;
        auto issuedBy=[](X509 *cert,X509 *issuer) {
            if (X509_NAME_cmp(X509_get_issuer_name(cert),X509_get_subject_name(issuer))) return false;
            auto *key=X509_get0_pubkey(issuer);
            return key && X509_verify(cert,key)==1;
        };
        std::function<void(QByteArrayView,int)> inspect=[&](QByteArrayView bytes,int depth) {
            if (--budget<0 || depth>4 || bytes.size()>16*MiB) {
                if (incomplete) *incomplete=true;
                return;
            }
            const auto *der=reinterpret_cast<const unsigned char *>(bytes.data());
            std::unique_ptr<PKCS7,decltype(&PKCS7_free)> signature(
                d2i_PKCS7(nullptr,&der,bytes.size()),PKCS7_free);
            const auto *endDer=reinterpret_cast<const unsigned char *>(bytes.data()+bytes.size());
            // Outer WIN_CERTIFICATE may include up to seven alignment bytes.
            if (!signature || !PKCS7_type_is_signed(signature.get()) || !signature->d.sign ||
                endDer-der>(depth?0:7) || !std::all_of(der,endDer,[](unsigned char c){ return !c; })) {
                if (incomplete) *incomplete=true;
                return;
            }
            auto *signers=PKCS7_get_signer_info(signature.get());
            auto *chain=signature->d.sign->cert;
            const auto content=signatureContent(signature.get(),"1.3.6.1.4.1.311.2.1.4");
            const bool bound=boundToImage(content);
            for (int i=0;signers && i<sk_PKCS7_SIGNER_INFO_num(signers);++i) {
                auto *signer=sk_PKCS7_SIGNER_INFO_value(signers,i);
                X509 *cert=PKCS7_cert_from_signer_info(signature.get(),signer);
                QDateTime timestamp;
                auto *type=PKCS7_get_signed_attribute(signer,NID_pkcs9_contentType);
                const bool valid=bound && uniqueSignedAttribute(signer,NID_pkcs9_contentType) && type && type->type==V_ASN1_OBJECT &&
                    oidEquals(type->value.object,"1.3.6.1.4.1.311.2.1.4") &&
                    (validSignerDigest(signer,cert,content) ||
                     validSignerDigest(signer,cert,signedDerBody(content)));
                if (valid) {
                    // UEFI 2.11 section 32: a revoked TSA must never grant
                    // an exception for a publisher certificate revoked later.
                    const auto time=trustedTimestamp(signature.get(),signer,&timestamps,
                        [this](X509 *tsa) { return matches(tsa,{})!=0; });
                    if (time.isValid() && asn1Date(X509_get0_notBefore(cert))<=time &&
                        time<=asn1Date(X509_get0_notAfter(cert))) timestamp=time;
                    if (trusted && !*trusted && allow && !allow->isEmpty()) {
                        const auto flags=X509_get_extension_flags(cert);
                        const bool codeSigning=(X509_get_key_usage(cert)&KU_DIGITAL_SIGNATURE) &&
                            (!(flags&EXFLAG_XKUSAGE) || (X509_get_extended_key_usage(cert)&XKU_CODE_SIGN));
                        *trusted=codeSigning &&
                            verifyCertificate(cert,chain,nullptr,timestamp,X509_PURPOSE_ANY,allow,
                                [&](X509 *node) { return matches(node,timestamp)!=0; },reason);
                        if (!codeSigning && reason) *reason=QStringLiteral("signer lacks code signing usage");
                    }
                } else cert=nullptr;
                QSet<X509*> seen;
                std::function<void(X509*,int)> checkChain=[&](X509 *node,int depth) {
                    if (!node || seen.contains(node)) return;
                    if (depth>=16 || seen.size()>=64) {
                        if (incomplete) *incomplete=true;
                        return;
                    }
                    seen.insert(node);
                    const bool validAtStamp=timestamp.isValid() &&
                        asn1Date(X509_get0_notBefore(node))<=timestamp &&
                        timestamp<=asn1Date(X509_get0_notAfter(node));
                    const auto at=validAtStamp?timestamp:QDateTime();
                    result=qMax(result,matches(node,at));
                    if (result==2) return;
                    for (int j=0;chain && j<sk_X509_num(chain) && result<2;++j) {
                        auto *candidate=sk_X509_value(chain,j);
                        if (!seen.contains(candidate) && issuedBy(node,candidate))
                            checkChain(candidate,depth+1);
                    }
                    // A signature may omit its trust anchor. The firmware db
                    // also gives us certificates to compare against DBX hashes.
                    auto checkIssuers=[&](const QSet<QByteArray> &issuers) {
                        for (const auto &entry : issuers) {
                            const auto *start=reinterpret_cast<const unsigned char *>(entry.constData());
                            std::unique_ptr<X509,decltype(&X509_free)> issuer(
                                d2i_X509(nullptr,&start,entry.size()),X509_free);
                            if (!issuer || !issuedBy(node,issuer.get())) continue;
                            const bool issuerValidAtStamp=at.isValid() &&
                                asn1Date(X509_get0_notBefore(issuer.get()))<=at &&
                                at<=asn1Date(X509_get0_notAfter(issuer.get()));
                            result=qMax(result,matches(issuer.get(),issuerValidAtStamp?at:QDateTime()));
                            if (result==2) break;
                        }
                    };
                    if (result<2) checkIssuers(certificates);
                    if (result<2 && allow) checkIssuers(*allow);
                };
                checkChain(cert,0);
                for (int j=0;signer->unauth_attr && j<sk_X509_ATTRIBUTE_num(signer->unauth_attr);++j) {
                    auto *attribute=sk_X509_ATTRIBUTE_value(signer->unauth_attr,j);
                    if (!oidEquals(X509_ATTRIBUTE_get0_object(attribute),"1.3.6.1.4.1.311.2.4.1")) continue;
                    for (int k=0;k<X509_ATTRIBUTE_count(attribute) && budget>0;++k) {
                        auto *value=X509_ATTRIBUTE_get0_type(attribute,k);
                        if (value && value->type==V_ASN1_SEQUENCE)
                            inspect(asn1Bytes(value->value.sequence),depth+1);
                    }
                }
            }
        };
        while (pos+8<=end && budget>0) {
            const qint64 length=le32(data,pos);
            if (length<8 || pos+length>end) break;
            if (le16(data,pos+6)==2) inspect(QByteArrayView(data).sliced(pos+8,length-8),0);
            pos+=(length+7)&~7LL;
        }
        if (incomplete && pos<end) *incomplete=true;
        return result;
    }
};
