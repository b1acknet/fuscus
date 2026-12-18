// SPDX-License-Identifier: GPL-3.0-or-later
// Local catalog only. Neither the signing identity nor its trust anchors
// are inferred from an FFU. Never add the PFX chain to the trust store.
struct FfuIdentity {
    EVP_PKEY *key=nullptr;
    X509 *leaf=nullptr;
    STACK_OF(X509) *chain=nullptr;
    FfuIdentity()=default;
    FfuIdentity(const FfuIdentity &)=delete;
    FfuIdentity &operator=(const FfuIdentity &)=delete;
    ~FfuIdentity() {
        EVP_PKEY_free(key);
        X509_free(leaf);
        sk_X509_pop_free(chain,X509_free);
    }
};

inline std::shared_ptr<FfuIdentity> loadFfuIdentity(const QString &path,const QString &password)
{
    QFile f(path);
    require(f.open(QIODevice::ReadOnly) && f.size()>0 && f.size()<=4*MiB,"MSG_064");
    const auto data=f.read(4*MiB);
    require(data.size()==f.size() && f.error()==QFileDevice::NoError,"MSG_064");
    const auto *ptr=reinterpret_cast<const unsigned char *>(data.constData());
    std::unique_ptr<PKCS12,decltype(&PKCS12_free)> bundle(d2i_PKCS12(nullptr,&ptr,data.size()),PKCS12_free);
    auto id=std::make_shared<FfuIdentity>();
    auto pass=password.toUtf8();
    const bool loaded=bundle && ptr==reinterpret_cast<const unsigned char *>(data.constEnd()) &&
        !pass.contains('\0') && PKCS12_parse(bundle.get(),pass.constData(),&id->key,&id->leaf,&id->chain)==1;
    OPENSSL_cleanse(pass.data(),pass.size());
    require(loaded && id->key && id->leaf && X509_check_private_key(id->leaf,id->key)==1 &&
        (X509_get_extension_flags(id->leaf)&EXFLAG_XKUSAGE) &&
        (X509_get_extended_key_usage(id->leaf)&XKU_CODE_SIGN) &&
        (X509_get_key_usage(id->leaf)&KU_DIGITAL_SIGNATURE) &&
        Revocation::verifyCertificate(id->leaf,id->chain,"FUSCUS_FFU_CA_FILE",{},X509_PURPOSE_ANY),
        QStringLiteral("FFU: expected a trusted PKCS#12 code signing identity"));
    return id;
}

inline QByteArray signFfuTable(const FfuIdentity &id,const QByteArray &hashes)
{
    // Microsoft CatalogListMemberV2 with one SPC_INDIRECT_DATA member.
    auto field=[](unsigned char tag,const QByteArray &value) {
        QByteArray result(1,char(tag));
        if (value.size()<128) result+=char(value.size());
        else if (value.size()<256) { result+=char(0x81); result+=char(value.size()); }
        else {
            require(value.size()<65536,"FFU CTL");
            result+=char(0x82);
            result+=char(value.size()>>8);
            result+=char(value.size());
        }
        return result+value;
    };
    auto seq=[&](const QByteArray &v) { return field(0x30,v); };
    const auto digest=QCryptographicHash::hash(hashes,QCryptographicHash::Sha256);
    const auto indirect=seq(seq(QByteArray::fromHex("060a2b060104018237020119a2028000"))+
        seq(QByteArray::fromHex("300d06096086480165030402010500")+field(4,digest)));
    const auto attr=seq(QByteArray::fromHex("060a2b060104018237020104")+field(0x31,indirect));
    // Microsoft CatalogMemberEncoder uses [2] IMPLICIT NULL for CAT_MEMBERINFO2.
    // The SHA-1 member is only a legacy lookup key. The indirect digest
    // and the signed attributes both continue to use SHA-256.
    const auto marker=seq(QByteArray::fromHex("060a2b0601040182370c020331028200"));
    const auto legacyKey=QCryptographicHash::hash(hashes,QCryptographicHash::Sha1);
    const auto legacyMember=seq(field(4,legacyKey)+field(0x31,marker));
    const auto member=seq(field(4,digest)+field(0x31,marker+attr));
    const auto members=legacyKey<digest?legacyMember+member:member+legacyMember;
    const auto body=seq(QByteArray::fromHex("060a2b0601040182370c0101"))+
        field(4,QUuid::createUuid().toRfc4122())+
        field(0x17,QDateTime::currentDateTimeUtc().toString("yyMMddHHmmss'Z'").toLatin1())+
        seq(QByteArray::fromHex("060a2b0601040182370c01030500"))+seq(members);
    const auto ctl=seq(body);
    const auto hash=QCryptographicHash::hash(body,QCryptographicHash::Sha256);
    const char *oid="1.3.6.1.4.1.311.10.1";
    std::unique_ptr<PKCS7,decltype(&PKCS7_free)> p(PKCS7_new(),PKCS7_free);
    require(p && PKCS7_set_type(p.get(),NID_pkcs7_signed)==1 &&
        PKCS7_add_certificate(p.get(),id.leaf)==1,"FFU PKCS7");
    for (int i=0;id.chain && i<sk_X509_num(id.chain);++i)
        require(PKCS7_add_certificate(p.get(),sk_X509_value(id.chain,i))==1,"FFU chain");
    auto *signer=PKCS7_add_signature(p.get(),id.leaf,id.key,EVP_sha256());
    require(signer && PKCS7_add_attrib_content_type(signer,OBJ_txt2obj(oid,1))==1 &&
        PKCS7_add1_attrib_digest(signer,reinterpret_cast<const unsigned char *>(hash.constData()),hash.size())==1 &&
        PKCS7_SIGNER_INFO_sign(signer)==1,"FFU signature");
    auto *content=p->d.sign->contents;
    require(content && !content->d.ptr,"FFU CTL");
    ASN1_OBJECT_free(content->type);
    content->type=OBJ_txt2obj(oid,1);
    content->d.other=ASN1_TYPE_new();
    require(content->type && content->d.other,"FFU CTL");
    ASN1_TYPE_set(content->d.other,V_ASN1_SEQUENCE,ASN1_STRING_type_new(V_ASN1_SEQUENCE));
    require(content->d.other->value.sequence &&
        ASN1_STRING_set(content->d.other->value.sequence,ctl.constData(),ctl.size())==1,"FFU CTL");
    const int size=i2d_PKCS7(p.get(),nullptr);
    require(size>0 && size<=16*MiB,"FFU PKCS7");
    QByteArray catalog(size,Qt::Uninitialized);
    auto *ptr=reinterpret_cast<unsigned char *>(catalog.data());
    require(i2d_PKCS7(p.get(),&ptr)==size && Revocation::verifyFfuCatalog(catalog,hashes),
        QStringLiteral("FFU catalog self-verification failed"));
    return catalog;
}
