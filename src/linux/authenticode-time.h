// SPDX-License-Identifier: GPL-3.0-or-later
// OpenSSL validates the RFC 3161 signature, ESS certificate identifier and
// timestamping EKU. The message imprint covers the publisher's signature.
inline QDateTime asn1Date(const ASN1_TIME *time)
{
    struct tm value={};
    if (!time || !ASN1_TIME_to_tm(time,&value)) return {};
    return QDateTime(QDate(value.tm_year+1900,value.tm_mon+1,value.tm_mday),
        QTime(value.tm_hour,value.tm_min,value.tm_sec),Qt::UTC);
}

inline QByteArray asn1Bytes(const ASN1_STRING *value)
{
    return value?QByteArray(reinterpret_cast<const char *>(ASN1_STRING_get0_data(value)),
                           ASN1_STRING_length(value)):QByteArray();
}

inline bool oidEquals(const ASN1_OBJECT *obj,const char *oid)
{
    char text[96];
    return obj && OBJ_obj2txt(text,sizeof text,obj,1)>0 && !strcmp(text,oid);
}

inline X509_STORE *trustStore(const char *variable,const QDateTime &at,
                              const QSet<QByteArray> *firmware=nullptr)
{
    auto *store=X509_STORE_new();
    if (!store) return nullptr;
    const auto path=variable?qgetenv(variable):QByteArray();
    bool loaded=false;
    if (!path.isEmpty()) loaded=X509_STORE_load_locations(store,path.constData(),nullptr)==1;
    else if (firmware) {
        for (const auto &der : *firmware) {
            const auto *ptr=reinterpret_cast<const unsigned char *>(der.constData());
            std::unique_ptr<X509,decltype(&X509_free)> root(d2i_X509(nullptr,&ptr,der.size()),X509_free);
            if (root && ptr==reinterpret_cast<const unsigned char *>(der.constEnd()) &&
                X509_STORE_add_cert(store,root.get())==1) loaded=true;
        }
        X509_VERIFY_PARAM_set_flags(X509_STORE_get0_param(store),X509_V_FLAG_PARTIAL_CHAIN);
    } else loaded=X509_STORE_set_default_paths(store)==1;
    if (!loaded) { X509_STORE_free(store); return nullptr; }
    if (at.isValid()) X509_VERIFY_PARAM_set_time(X509_STORE_get0_param(store),at.toSecsSinceEpoch());
    X509_VERIFY_PARAM_set_auth_level(X509_STORE_get0_param(store),2);
    return store;
}

inline bool verifyCertificate(X509 *cert,STACK_OF(X509) *chain,const char *roots,
                              const QDateTime &when,int purpose,const QSet<QByteArray> *firmware=nullptr,
                              const std::function<bool(X509 *)> &forbidden={},QString *reason=nullptr)
{
    std::unique_ptr<X509_STORE,decltype(&X509_STORE_free)> store(trustStore(roots,when,firmware),X509_STORE_free);
    std::unique_ptr<X509_STORE_CTX,decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(),X509_STORE_CTX_free);
    if (!store || !ctx || !cert || X509_STORE_CTX_init(ctx.get(),store.get(),cert,chain)!=1 ||
        X509_STORE_CTX_set_purpose(ctx.get(),purpose)!=1) return false;
    if (X509_verify_cert(ctx.get())!=1) {
        if (reason) *reason=QStringLiteral("%1 at chain depth %2")
            .arg(QString::fromLatin1(X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get()))))
            .arg(X509_STORE_CTX_get_error_depth(ctx.get()));
        return false;
    }
    if (!forbidden) return true;
    // Inspect only the path built by OpenSSL, including a root omitted from SignedData.
    const auto *verified=X509_STORE_CTX_get0_chain(ctx.get());
    if (!verified || sk_X509_num(verified)<=0) return false;
    for (int i=0;i<sk_X509_num(verified);++i)
        if (forbidden(sk_X509_value(verified,i))) {
            if (reason) *reason=QStringLiteral("revoked certificate at chain depth %1").arg(i);
            return false;
        }
    return true;
}

inline QDateTime verifiedRfc3161(const QByteArray &der,const QByteArray &publisherSignature,
                                const QSet<QByteArray> *firmware=nullptr,
                                const std::function<bool(X509 *)> &forbidden={})
{
    if (der.isEmpty() || der.size()>4*MiB || publisherSignature.isEmpty()) return {};
    const auto *ptr=reinterpret_cast<const unsigned char *>(der.constData());
    std::unique_ptr<PKCS7,decltype(&PKCS7_free)> token(d2i_PKCS7(nullptr,&ptr,der.size()),PKCS7_free);
    if (!token || ptr!=reinterpret_cast<const unsigned char *>(der.constEnd())) return {};
    std::unique_ptr<TS_TST_INFO,decltype(&TS_TST_INFO_free)> info(
        PKCS7_to_TS_TST_INFO(token.get()),TS_TST_INFO_free);
    if (!info) return {};
    const auto when=asn1Date(TS_TST_INFO_get_time(info.get()));
    if (!when.isValid() || when>QDateTime::currentDateTimeUtc()) return {};
    std::unique_ptr<TS_VERIFY_CTX,decltype(&TS_VERIFY_CTX_free)> verify(
        TS_VERIFY_CTX_new(),TS_VERIFY_CTX_free);
    if (!verify) return {};
    auto *store=trustStore("FUSCUS_TSA_CA_FILE",when,firmware);
    if (!store) return {};
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    TS_VERIFY_CTX_set0_store(verify.get(),store);
#else
    TS_VERIFY_CTX_set_store(verify.get(),store);
#endif
    auto *bio=BIO_new_mem_buf(publisherSignature.constData(),publisherSignature.size());
    if (!bio) return {};
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    TS_VERIFY_CTX_set0_data(verify.get(),bio);
#else
    TS_VERIFY_CTX_set_data(verify.get(),bio);
#endif
    TS_VERIFY_CTX_set_flags(verify.get(),TS_VFY_SIGNATURE|TS_VFY_VERSION|TS_VFY_DATA);
    if (TS_RESP_verify_token(verify.get(),token.get())!=1) return {};
    if (forbidden) {
        auto *signers=PKCS7_get_signer_info(token.get());
        if (!signers || sk_PKCS7_SIGNER_INFO_num(signers)!=1) return {};
        auto *cert=PKCS7_cert_from_signer_info(token.get(),sk_PKCS7_SIGNER_INFO_value(signers,0));
        if (!verifyCertificate(cert,token->d.sign->cert,"FUSCUS_TSA_CA_FILE",when,
                               X509_PURPOSE_TIMESTAMP_SIGN,firmware,forbidden)) return {};
    }
    return when;
}

inline bool uniqueSignedAttribute(PKCS7_SIGNER_INFO *signer,int nid)
{
    int count=0;
    for (int i=0;signer && signer->auth_attr && i<sk_X509_ATTRIBUTE_num(signer->auth_attr);++i) {
        auto *attr=sk_X509_ATTRIBUTE_value(signer->auth_attr,i);
        if (OBJ_obj2nid(X509_ATTRIBUTE_get0_object(attr))!=nid) continue;
        if (++count>1 || X509_ATTRIBUTE_count(attr)!=1) return false;
    }
    return count==1;
}

inline bool validSignerDigest(PKCS7_SIGNER_INFO *signer,X509 *cert,const QByteArray &data)
{
    if (!signer || !cert || !signer->digest_alg || !signer->auth_attr || !signer->enc_digest) return false;
    const auto *algorithm=EVP_get_digestbyobj(signer->digest_alg->algorithm);
    auto *attr=PKCS7_get_signed_attribute(signer,NID_pkcs9_messageDigest);
    if (!algorithm || !attr || attr->type!=V_ASN1_OCTET_STRING || data.isEmpty() ||
        !uniqueSignedAttribute(signer,NID_pkcs9_messageDigest)) return false;
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int size=0;
    if (!EVP_Digest(data.constData(),data.size(),hash,&size,algorithm,nullptr) ||
        asn1Bytes(attr->value.octet_string)!=QByteArray(reinterpret_cast<const char *>(hash),size)) return false;
    unsigned char *attrs=nullptr;
    const int length=ASN1_item_i2d(reinterpret_cast<ASN1_VALUE *>(signer->auth_attr),&attrs,
        ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    const auto signature=asn1Bytes(signer->enc_digest);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    const bool verified=length>0 && ctx &&
        EVP_DigestVerifyInit(ctx.get(),nullptr,algorithm,nullptr,X509_get0_pubkey(cert))==1 &&
        EVP_DigestVerify(ctx.get(),reinterpret_cast<const unsigned char *>(signature.constData()),
            signature.size(),attrs,length)==1;
    OPENSSL_free(attrs);
    return verified;
}

inline QDateTime trustedTimestamp(PKCS7 *publisher,PKCS7_SIGNER_INFO *signer,
                                  const QSet<QByteArray> *firmware=nullptr,
                                  const std::function<bool(X509 *)> &forbidden={})
{
    if (!publisher || !signer || !signer->unauth_attr || !signer->enc_digest) return {};
    const auto signature=asn1Bytes(signer->enc_digest);
    QDateTime earliest;
    for (int i=0;i<sk_X509_ATTRIBUTE_num(signer->unauth_attr);++i) {
        auto *attr=sk_X509_ATTRIBUTE_value(signer->unauth_attr,i);
        auto *oid=X509_ATTRIBUTE_get0_object(attr);
        const bool rfc=oidEquals(oid,"1.3.6.1.4.1.311.3.3.1") || oidEquals(oid,"1.2.840.113549.1.9.16.2.14");
        const bool legacy=OBJ_obj2nid(oid)==NID_pkcs9_countersignature;
        if (!rfc && !legacy) continue;
        for (int j=0;j<X509_ATTRIBUTE_count(attr);++j) {
            auto *value=X509_ATTRIBUTE_get0_type(attr,j);
            if (!value || value->type!=V_ASN1_SEQUENCE) continue;
            const auto der=asn1Bytes(value->value.sequence);
            QDateTime date;
            if (rfc) date=verifiedRfc3161(der,signature,firmware,forbidden);
            else {
                const auto *ptr=reinterpret_cast<const unsigned char *>(der.constData());
                std::unique_ptr<PKCS7_SIGNER_INFO,decltype(&PKCS7_SIGNER_INFO_free)> counter(
                    d2i_PKCS7_SIGNER_INFO(nullptr,&ptr,der.size()),PKCS7_SIGNER_INFO_free);
                if (!counter || ptr!=reinterpret_cast<const unsigned char *>(der.constEnd())) continue;
                auto *time=PKCS7_get_signed_attribute(counter.get(),NID_pkcs9_signingTime);
                if (!uniqueSignedAttribute(counter.get(),NID_pkcs9_signingTime) ||
                    PKCS7_get_signed_attribute(counter.get(),NID_pkcs9_contentType) ||
                    !time || (time->type!=V_ASN1_UTCTIME && time->type!=V_ASN1_GENERALIZEDTIME)) continue;
                date=asn1Date(time->value.asn1_string);
                auto *cert=PKCS7_cert_from_signer_info(publisher,counter.get());
                if (!date.isValid() || date>QDateTime::currentDateTimeUtc() ||
                    !validSignerDigest(counter.get(),cert,signature) ||
                    !verifyCertificate(cert,publisher->d.sign->cert,"FUSCUS_TSA_CA_FILE",date,
                                       X509_PURPOSE_TIMESTAMP_SIGN,firmware,forbidden)) date={};
            }
            if (date.isValid() && (!earliest.isValid() || date<earliest)) earliest=date;
        }
    }
    return earliest;
}

struct DerField {
    int tag=0;
    QByteArrayView encoded,value;
};

inline DerField nextDer(QByteArrayView &data)
{
    if (data.size()<2) return {};
    const auto *ptr=reinterpret_cast<const unsigned char *>(data.data());
    auto *start=ptr;
    long length=0;
    int tag=0,cls=0;
    const int flags=ASN1_get_object(&ptr,&length,&tag,&cls,data.size());
    const qsizetype header=ptr-start;
    if ((flags&0x81) || length<0 || header>data.size() || length>data.size()-header) return {};
    DerField field{cls|tag|((flags&V_ASN1_CONSTRUCTED)?V_ASN1_CONSTRUCTED:0),
        data.first(header+length),data.sliced(header,length)};
    data=data.sliced(header+length);
    return field;
}

inline bool derOid(const DerField &field,const char *oid)
{
    if (field.tag!=V_ASN1_OBJECT) return false;
    const auto *ptr=reinterpret_cast<const unsigned char *>(field.encoded.data());
    std::unique_ptr<ASN1_OBJECT,decltype(&ASN1_OBJECT_free)> parsed(
        d2i_ASN1_OBJECT(nullptr,&ptr,field.encoded.size()),ASN1_OBJECT_free);
    return oidEquals(parsed.get(),oid);
}

inline QByteArray signatureContent(PKCS7 *signature,const char *oid)
{
    if (!signature || !PKCS7_type_is_signed(signature) || !signature->d.sign ||
        !signature->d.sign->contents || !oidEquals(signature->d.sign->contents->type,oid)) return {};
    const auto *content=signature->d.sign->contents->d.other;
    if (!content || (content->type!=V_ASN1_SEQUENCE && content->type!=V_ASN1_OCTET_STRING)) return {};
    return asn1Bytes(content->value.asn1_string);
}

inline QByteArray signedDerBody(const QByteArray &der)
{
    QByteArrayView cursor(der);
    const auto field=nextDer(cursor);
    if (field.tag!=(V_ASN1_CONSTRUCTED|V_ASN1_SEQUENCE) || !cursor.isEmpty()) return {};
    return field.value.toByteArray();
}

inline bool indirectDigest(QByteArrayView bytes,const QByteArray &expected,
                           const char *oid="2.16.840.1.101.3.4.2.1")
{
    auto sequence=nextDer(bytes);
    if (sequence.tag!=(V_ASN1_CONSTRUCTED|V_ASN1_SEQUENCE) || !bytes.isEmpty()) return false;
    auto fields=sequence.value;
    if (nextDer(fields).tag!=(V_ASN1_CONSTRUCTED|V_ASN1_SEQUENCE)) return false;
    auto digest=nextDer(fields);
    if (digest.tag!=(V_ASN1_CONSTRUCTED|V_ASN1_SEQUENCE) || !fields.isEmpty()) return false;
    fields=digest.value;
    auto algorithm=nextDer(fields);
    if (algorithm.tag!=(V_ASN1_CONSTRUCTED|V_ASN1_SEQUENCE)) return false;
    auto parameters=algorithm.value;
    if (expected.isEmpty() || !derOid(nextDer(parameters),oid)) return false;
    if (!parameters.isEmpty()) {
        const auto param=nextDer(parameters);
        if (param.tag!=V_ASN1_NULL || !param.value.isEmpty() || !parameters.isEmpty()) return false;
    }
    const auto hash=nextDer(fields);
    return hash.tag==V_ASN1_OCTET_STRING && fields.isEmpty() && hash.value==QByteArrayView(expected);
}
