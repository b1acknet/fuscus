// SPDX-License-Identifier: GPL-3.0-or-later
// Verify the signed Microsoft CTL and bind its indirect SHA-256 digest to
// the exact FFU hash table before trusting any payload blocks.
inline bool catalogHasDigest(const QByteArray &ctl,const QByteArray &hash)
{
    QByteArrayView all(ctl);
    auto outer=nextDer(all);
    const int sequence=V_ASN1_SEQUENCE|V_ASN1_CONSTRUCTED;
    if (outer.tag!=sequence || !all.isEmpty()) return false;
    auto fields=outer.value;
    auto usage=nextDer(fields);
    if (usage.tag==V_ASN1_INTEGER) usage=nextDer(fields);
    if (usage.tag!=sequence) return false;
    auto usages=usage.value;
    bool catalogUsage=false;
    while (!usages.isEmpty()) {
        const auto oid=nextDer(usages);
        if (oid.tag!=V_ASN1_OBJECT) return false;
        catalogUsage|=derOid(oid,"1.3.6.1.4.1.311.12.1.1");
    }
    if (!catalogUsage) return false;
    auto update=nextDer(fields);
    if (update.tag==V_ASN1_OCTET_STRING) update=nextDer(fields);
    if (update.tag==V_ASN1_INTEGER) update=nextDer(fields);
    if (update.tag!=V_ASN1_UTCTIME && update.tag!=V_ASN1_GENERALIZEDTIME) return false;
    auto algorithm=nextDer(fields);
    if (algorithm.tag==V_ASN1_UTCTIME || algorithm.tag==V_ASN1_GENERALIZEDTIME)
        algorithm=nextDer(fields);
    if (algorithm.tag!=sequence) return false;
    const auto members=nextDer(fields);
    if (members.tag!=sequence) return false;
    auto memberCursor=members.value;
    while (!memberCursor.isEmpty()) {
        auto member=nextDer(memberCursor);
        if (member.tag!=sequence) return false;
        auto values=member.value;
        if (nextDer(values).tag!=V_ASN1_OCTET_STRING) return false;
        auto attrs=nextDer(values);
        if (attrs.tag!=(V_ASN1_SET|V_ASN1_CONSTRUCTED) || !values.isEmpty()) return false;
        auto attributes=attrs.value;
        while (!attributes.isEmpty()) {
            auto attr=nextDer(attributes);
            if (attr.tag!=sequence) return false;
            auto elements=attr.value;
            if (!derOid(nextDer(elements),"1.3.6.1.4.1.311.2.1.4")) continue;
            const auto value=nextDer(elements);
            if (!elements.isEmpty()) continue;
            if (value.tag==(V_ASN1_SET|V_ASN1_CONSTRUCTED)) {
                if (indirectDigest(value.value,hash)) return true;
            } else if (indirectDigest(value.encoded,hash)) return true;
        }
    }
    return false;
}

inline bool verifyFfuCatalog(const QByteArray &catalog,const QByteArray &hashTable)
{
    if (catalog.isEmpty() || catalog.size()>16*MiB) return false;
    const auto *ptr=reinterpret_cast<const unsigned char *>(catalog.constData());
    std::unique_ptr<PKCS7,decltype(&PKCS7_free)> signature(d2i_PKCS7(nullptr,&ptr,catalog.size()),PKCS7_free);
    if (!signature || ptr!=reinterpret_cast<const unsigned char *>(catalog.constEnd())) return false;
    const auto ctl=signatureContent(signature.get(),"1.3.6.1.4.1.311.10.1");
    if (!catalogHasDigest(ctl,QCryptographicHash::hash(hashTable,QCryptographicHash::Sha256))) return false;
    const auto body=signedDerBody(ctl);
    auto *signers=PKCS7_get_signer_info(signature.get());
    for (int i=0;signers && i<sk_PKCS7_SIGNER_INFO_num(signers);++i) {
        auto *info=sk_PKCS7_SIGNER_INFO_value(signers,i);
        auto *cert=PKCS7_cert_from_signer_info(signature.get(),info);
        if (!cert || !(X509_get_key_usage(cert)&KU_DIGITAL_SIGNATURE) || !(X509_get_extended_key_usage(cert)&XKU_CODE_SIGN) ||
            !(X509_get_extension_flags(cert)&EXFLAG_XKUSAGE)) continue;
        auto *type=PKCS7_get_signed_attribute(info,NID_pkcs9_contentType);
        if (!uniqueSignedAttribute(info,NID_pkcs9_contentType) || !type || type->type!=V_ASN1_OBJECT ||
            !oidEquals(type->value.object,"1.3.6.1.4.1.311.10.1")) continue;
        if (!validSignerDigest(info,cert,ctl) && !validSignerDigest(info,cert,body)) continue;
        const auto at=trustedTimestamp(signature.get(),info);
        if (verifyCertificate(cert,signature->d.sign->cert,"FUSCUS_FFU_CA_FILE",at,X509_PURPOSE_ANY))
            return true;
    }
    return false;
}
