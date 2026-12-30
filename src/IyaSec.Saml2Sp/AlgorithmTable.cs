// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

namespace IyaSec.Saml;

/// <summary>Who implements an algorithm: a maintained standard library, or this library's own code.</summary>
internal enum CryptoProvider
{
    /// <summary>The standard library the row names does the cryptography.</summary>
    Standard,

    /// <summary>This library's own code does it, because no released standard library supports it yet.</summary>
    Iya,
}

/// <summary>
/// One algorithm: its kind (<see cref="AlgorithmTable.Jws"/>, ...), its identifier (a JWS alg, an
/// XML Signature or XML Encryption URI), its provider, what implements it, and, for an Iya row,
/// what has to be released before it can move to a standard library.
/// </summary>
internal sealed record AlgorithmRow(string Kind, string Id, CryptoProvider Provider, string Implementation, string? MovesWhen);

/// <summary>
/// The algorithm table: the ONE place a provider is chosen for every algorithm this library
/// verifies, signs or decrypts. <see cref="JoseProviders"/> (JWS) and
/// <see cref="XmlSignatureProviders"/> (XML Signature) read it; XML Encryption is all Iya
/// (<see cref="XmlDecryption"/>), because System.Security.Cryptography.Xml's EncryptedXml has none
/// of xmlenc11's RSA-OAEP, AES-GCM, ECDH-ES or ML-KEM. Moving an algorithm to the standard library
/// is changing its row from <see cref="CryptoProvider.Iya"/> to <see cref="CryptoProvider.Standard"/>
/// (and, for XML Signature, nothing else: its SignatureDescription is then not registered).
/// <c>AlgorithmTableTests</c> lists every Iya row with what it waits for. Which algorithms are
/// accepted at all is <see cref="SignatureAlgorithms"/>, unchanged; this table only says who does them.
/// </summary>
internal static class AlgorithmTable
{
    public const string Jws = "jws";
    public const string XmlSignature = "xml-signature";
    public const string XmlDigest = "xml-digest";
    public const string XmlCanonicalization = "xml-c14n";
    public const string XmlKeyTransport = "xml-key-transport";
    public const string XmlKeyAgreement = "xml-key-agreement";
    public const string XmlKeyWrap = "xml-key-wrap";
    public const string XmlContent = "xml-content";

    const string IdentityModel = "Microsoft.IdentityModel.JsonWebTokens 8.26.0 (JsonWebTokenHandler)";
    const string IdentityModelCustom = "JsonWebTokenHandler parses; our SignatureProvider (CustomCryptoProvider) over BouncyCastle";
    const string SignedXmlOwn = "System.Security.Cryptography.Xml 10.0.16 (SignedXml)";
    const string SignedXmlCustom = "SignedXml parses; our SignatureDescription (CryptoConfig)";
    const string NoEdDsa = "a Microsoft.IdentityModel release with EdDSA (RFC 8037) on every OS .NET 10 runs on; 8.26.0 has none";
    const string NoK1 = "a Microsoft.IdentityModel release with ES256K (RFC 8812); 8.26.0 has none";
    const string NoMlDsa = "a Microsoft.IdentityModel release that verifies ML-DSA (RFC 9964) AKP keys without OpenSSL 3.5; 8.26.0 has none";
    const string NoSlhDsa = "a Microsoft.IdentityModel release with SLH-DSA once the JOSE name is registered; 8.26.0 has none";
    const string NoComposite = "a Microsoft.IdentityModel release with draft-ietf-jose-pq-composite-sigs once it is an RFC; 8.26.0 has none";
    const string NoXmlEcdsa = "a System.Security.Cryptography.Xml release with an ECDSA SignatureDescription (RFC 9231); 10.0.16 and 11.0.1 have none";
    const string NoXmlPq = "a System.Security.Cryptography.Xml release with the ML-DSA/SLH-DSA URIs, once draft-eastlake-rfc9231bis-xmlsec-uris is published; 10.0.16 and 11.0.1 have none";
    const string NoXmlEnc11 = "a System.Security.Cryptography.Xml release whose EncryptedXml has xmlenc11 (RSA-OAEP with digest and MGF, AES-GCM, ECDH-ES, ConcatKDF); 10.0.16 and 11.0.1 have only rsa-1_5, rsa-oaep-mgf1p and AES-CBC";
    const string NoXmlKem = "a System.Security.Cryptography.Xml release with ML-KEM and HKDF key derivation (draft URIs); none has";

    static AlgorithmRow S(string kind, string id, string implementation) => new(kind, id, CryptoProvider.Standard, implementation, null);

    static AlgorithmRow I(string kind, string id, string implementation, string movesWhen) => new(kind, id, CryptoProvider.Iya, implementation, movesWhen);

    const string More2001 = "http://www.w3.org/2001/04/xmldsig-more#";
    const string More2026 = "http://www.w3.org/2026/08/xmldsig-more#";
    const string XmlEnc = "http://www.w3.org/2001/04/xmlenc#";
    const string XmlEnc11 = "http://www.w3.org/2009/xmlenc11#";

    /// <summary>Every row. An identifier appears once per kind.</summary>
    public static readonly IReadOnlyList<AlgorithmRow> Rows = new[]
    {
        S(Jws, "RS256", IdentityModel), S(Jws, "RS384", IdentityModel), S(Jws, "RS512", IdentityModel),
        S(Jws, "PS256", IdentityModel), S(Jws, "PS384", IdentityModel), S(Jws, "PS512", IdentityModel),
        S(Jws, "ES256", IdentityModel), S(Jws, "ES384", IdentityModel), S(Jws, "ES512", IdentityModel),
        I(Jws, "ES256K", IdentityModelCustom, NoK1),
        I(Jws, "EdDSA", IdentityModelCustom, NoEdDsa),
        I(Jws, "Ed25519", IdentityModelCustom, NoEdDsa),
        I(Jws, "ML-DSA-44", IdentityModelCustom, NoMlDsa),
        I(Jws, "ML-DSA-65", IdentityModelCustom, NoMlDsa),
        I(Jws, "ML-DSA-87", IdentityModelCustom, NoMlDsa),
        I(Jws, "SLH-DSA-SHA2-128s", IdentityModelCustom, NoSlhDsa),
        I(Jws, "SLH-DSA-SHAKE-128s", IdentityModelCustom, NoSlhDsa),
        I(Jws, "ML-DSA-44-ES256", IdentityModelCustom, NoComposite),
        I(Jws, "ML-DSA-65-ES256", IdentityModelCustom, NoComposite),
        I(Jws, "ML-DSA-65-ES384", IdentityModelCustom, NoComposite),
        I(Jws, "ML-DSA-87-ES384", IdentityModelCustom, NoComposite),
        I(Jws, "ML-DSA-44-Ed25519", IdentityModelCustom, NoComposite),
        I(Jws, "ML-DSA-65-Ed25519", IdentityModelCustom, NoComposite),
        I(Jws, "ML-DSA-87-Ed448", IdentityModelCustom, NoComposite),

        S(XmlSignature, More2001 + "rsa-sha256", SignedXmlOwn),
        S(XmlSignature, More2001 + "rsa-sha384", SignedXmlOwn),
        S(XmlSignature, More2001 + "rsa-sha512", SignedXmlOwn),
        I(XmlSignature, More2001 + "ecdsa-sha256", SignedXmlCustom + " over .NET ECDsa, raw r || s", NoXmlEcdsa),
        I(XmlSignature, More2001 + "ecdsa-sha384", SignedXmlCustom + " over .NET ECDsa, raw r || s", NoXmlEcdsa),
        I(XmlSignature, More2001 + "ecdsa-sha512", SignedXmlCustom + " over .NET ECDsa, raw r || s", NoXmlEcdsa),
        I(XmlSignature, More2026 + "ml-dsa-44", SignedXmlCustom + " over BouncyCastle", NoXmlPq),
        I(XmlSignature, More2026 + "ml-dsa-65", SignedXmlCustom + " over BouncyCastle", NoXmlPq),
        I(XmlSignature, More2026 + "ml-dsa-87", SignedXmlCustom + " over BouncyCastle", NoXmlPq),
        I(XmlSignature, More2026 + "slh-dsa-sha2-128s", SignedXmlCustom + " over BouncyCastle", NoXmlPq),
        I(XmlSignature, More2026 + "slh-dsa-shake-128s", SignedXmlCustom + " over BouncyCastle", NoXmlPq),

        S(XmlDigest, "http://www.w3.org/2001/04/xmlenc#sha256", SignedXmlOwn),
        S(XmlDigest, More2001 + "sha384", SignedXmlOwn),
        S(XmlDigest, "http://www.w3.org/2001/04/xmlenc#sha512", SignedXmlOwn),

        S(XmlCanonicalization, "http://www.w3.org/2001/10/xml-exc-c14n#", SignedXmlOwn),
        S(XmlCanonicalization, "http://www.w3.org/2001/10/xml-exc-c14n#WithComments", SignedXmlOwn),
        S(XmlCanonicalization, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", SignedXmlOwn),
        S(XmlCanonicalization, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments", SignedXmlOwn),

        I(XmlKeyTransport, XmlEnc11 + "rsa-oaep", "XmlDecryption over .NET RSA", NoXmlEnc11),
        I(XmlKeyTransport, XmlEnc + "rsa-oaep-mgf1p", "XmlDecryption over .NET RSA (EncryptedXml has it, but only beside AES-CBC; kept with the other key methods)", NoXmlEnc11),
        I(XmlKeyTransport, More2026 + "ml-kem-512", "XmlDecryption over BouncyCastle", NoXmlKem),
        I(XmlKeyTransport, More2026 + "ml-kem-768", "XmlDecryption over BouncyCastle", NoXmlKem),
        I(XmlKeyTransport, More2026 + "ml-kem-1024", "XmlDecryption over BouncyCastle", NoXmlKem),
        I(XmlKeyAgreement, XmlEnc11 + "ECDH-ES", "XmlDecryption over .NET ECDiffieHellman, ConcatKDF, AES key wrap", NoXmlEnc11),
        I(XmlKeyWrap, XmlEnc + "kw-aes128", "XmlDecryption over .NET Aes (RFC 3394), under ECDH-ES only", NoXmlEnc11),
        I(XmlKeyWrap, XmlEnc + "kw-aes192", "XmlDecryption over .NET Aes (RFC 3394), under ECDH-ES only", NoXmlEnc11),
        I(XmlKeyWrap, XmlEnc + "kw-aes256", "XmlDecryption over .NET Aes (RFC 3394), under ECDH-ES only", NoXmlEnc11),
        I(XmlContent, XmlEnc11 + "aes128-gcm", "XmlDecryption over .NET AesGcm", NoXmlEnc11),
        I(XmlContent, XmlEnc11 + "aes192-gcm", "XmlDecryption over .NET AesGcm", NoXmlEnc11),
        I(XmlContent, XmlEnc11 + "aes256-gcm", "XmlDecryption over .NET AesGcm", NoXmlEnc11),
        I(XmlContent, XmlEnc + "aes128-cbc", "XmlDecryption over .NET Aes (only with allowCbcEncryption; one uniform error)", NoXmlEnc11),
        I(XmlContent, XmlEnc + "aes192-cbc", "XmlDecryption over .NET Aes (only with allowCbcEncryption; one uniform error)", NoXmlEnc11),
        I(XmlContent, XmlEnc + "aes256-cbc", "XmlDecryption over .NET Aes (only with allowCbcEncryption; one uniform error)", NoXmlEnc11),
    };

    static readonly Dictionary<(string, string), AlgorithmRow> ById = Rows.ToDictionary(row => (row.Kind, row.Id));

    /// <summary>True when the table has a row for <paramref name="id"/> of <paramref name="kind"/>.</summary>
    public static bool Has(string kind, string? id) => id != null && ById.ContainsKey((kind, id));

    /// <summary>The provider of <paramref name="id"/>; throws for an identifier with no row (a programming error).</summary>
    public static CryptoProvider Of(string kind, string id) =>
        ById.TryGetValue((kind, id), out var row) ? row.Provider : throw new KeyNotFoundException("no " + kind + " row for " + id);
}
