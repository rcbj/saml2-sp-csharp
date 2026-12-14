// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace IyaSec.Saml;

/// <summary>
/// The XML Signature methods the service provider signs with (AuthnRequest on HTTP-POST and
/// HTTP-Redirect, ArtifactResolve): RSA PKCS #1 v1.5 and ECDSA of RFC 9231, and ML-DSA and SLH-DSA
/// (pure, empty context) by the URIs of draft-eastlake-rfc9231bis-xmlsec-uris-11. The method comes
/// from the key; <c>signatureAlgorithm</c> chooses among the ones the key can make.
/// </summary>
public static class XmlSigning
{
    /// <summary>A SignatureMethod, the JWS name of the same signature, and the Reference digest it uses.</summary>
    public sealed record Method(string Name, string Uri, string KeyType, string? JwsAlg, HashAlgorithmName Hash, string DigestUri);

    const string Sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    const string Sha384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    const string Sha512 = "http://www.w3.org/2001/04/xmlenc#sha512";
    const string More2001 = "http://www.w3.org/2001/04/xmldsig-more#";
    const string More2026 = "http://www.w3.org/2026/08/xmldsig-more#";

    /// <summary>Every method offered, in the order a key's default is picked.</summary>
    public static readonly IReadOnlyList<Method> Offered = new[]
    {
        new Method("rsa-sha256", More2001 + "rsa-sha256", "RSA", "RS256", HashAlgorithmName.SHA256, Sha256),
        new Method("rsa-sha384", More2001 + "rsa-sha384", "RSA", "RS384", HashAlgorithmName.SHA384, Sha384),
        new Method("rsa-sha512", More2001 + "rsa-sha512", "RSA", "RS512", HashAlgorithmName.SHA512, Sha512),
        new Method("ecdsa-sha256", More2001 + "ecdsa-sha256", "EC", null, HashAlgorithmName.SHA256, Sha256),
        new Method("ecdsa-sha384", More2001 + "ecdsa-sha384", "EC", null, HashAlgorithmName.SHA384, Sha384),
        new Method("ecdsa-sha512", More2001 + "ecdsa-sha512", "EC", null, HashAlgorithmName.SHA512, Sha512),
        new Method("ml-dsa-44", More2026 + "ml-dsa-44", "ML-DSA-44", "ML-DSA-44", HashAlgorithmName.SHA256, Sha256),
        new Method("ml-dsa-65", More2026 + "ml-dsa-65", "ML-DSA-65", "ML-DSA-65", HashAlgorithmName.SHA384, Sha384),
        new Method("ml-dsa-87", More2026 + "ml-dsa-87", "ML-DSA-87", "ML-DSA-87", HashAlgorithmName.SHA512, Sha512),
        new Method("slh-dsa-sha2-128s", More2026 + "slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", HashAlgorithmName.SHA256, Sha256),
        new Method("slh-dsa-shake-128s", More2026 + "slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s", HashAlgorithmName.SHA256, Sha256),
    };

    /// <summary>The method a name (<c>ml-dsa-65</c>) or a SignatureMethod URI names, or null.</summary>
    public static Method? Find(string? nameOrUri) =>
        Offered.FirstOrDefault(method => method.Uri == nameOrUri || string.Equals(method.Name, nameOrUri, StringComparison.OrdinalIgnoreCase));

    /// <summary>The methods <paramref name="key"/> can make, its default first.</summary>
    public static IReadOnlyList<Method> For(JwsSigningKey key)
    {
        switch (key.Kty)
        {
            case "RSA":
                return Offered.Where(method => method.KeyType == "RSA").ToArray();
            case "EC":
            {
                var first = key.Curve switch { "P-256" => "ecdsa-sha256", "P-384" => "ecdsa-sha384", "P-521" => "ecdsa-sha512", _ => null };
                if (first == null) return Array.Empty<Method>();
                var ec = Offered.Where(method => method.KeyType == "EC").ToList();
                return ec.Where(method => method.Name == first).Concat(ec.Where(method => method.Name != first)).ToArray();
            }
            case "AKP":
                return Offered.Where(method => method.KeyType == key.AkpAlg).ToArray();
            default:
                return Array.Empty<Method>();
        }
    }

    /// <summary>
    /// The method to sign with: <paramref name="requested"/> (a name or URI) when the key can make it,
    /// otherwise the key's default. Throws <see cref="SamlException"/> (<c>config</c>).
    /// </summary>
    public static Method Choose(JwsSigningKey key, string? requested)
    {
        var possible = For(key);
        if (possible.Count == 0)
            throw new SamlException("config", "the " + key.Describe() + " key cannot sign SAML messages for iya-sts; use RSA (2048 bits or more), EC P-256/P-384/P-521, ML-DSA-44/65/87, SLH-DSA-SHA2-128s or SLH-DSA-SHAKE-128s");
        if (string.IsNullOrEmpty(requested)) return possible[0];
        var method = Find(requested) ?? throw new SamlException("config", "signatureAlgorithm " + requested + " is not one of " + string.Join(", ", Offered.Select(item => item.Name)));
        if (!possible.Contains(method))
            throw new SamlException("config", "signatureAlgorithm " + method.Name + " does not fit the " + key.Describe() + " key (it signs " + string.Join(", ", possible.Select(item => item.Name)) + ")");
        return method;
    }

    /// <summary>The SignatureValue octets: RSA PKCS #1 v1.5, ECDSA raw r || s (XML Signature 1.1), ML-DSA/SLH-DSA raw.</summary>
    public static byte[] Sign(JwsSigningKey key, Method method, byte[] data)
    {
        if (method.KeyType == "RSA") return key.Rsa!.SignData(data, method.Hash, RSASignaturePadding.Pkcs1);
        if (method.KeyType == "EC") return key.Ec!.SignData(data, method.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return key.Sign(method.JwsAlg!, data);
    }

    // ------------------------------------------------------------------ certificates

    /// <summary>
    /// A self-signed certificate for any signing key <see cref="For"/> accepts (BouncyCastle builds
    /// it, so ML-DSA and SLH-DSA keys get one too): RSA signs with SHA-256, EC with the curve's
    /// hash, ML-DSA and SLH-DSA with themselves.
    /// </summary>
    public static X509Certificate2 SelfSigned(JwsSigningKey key, CertificateSubject subject, int days)
    {
        var usage = key.Kty == "RSA" ? KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment
            : key.Kty == "EC" ? KeyUsage.DigitalSignature | KeyUsage.KeyAgreement
            : KeyUsage.DigitalSignature;
        return Issue(key.SubjectPublicKeyInfo(), subject, subject, key, days, usage, true);
    }

    /// <summary>
    /// A certificate for an encryption key (an ML-KEM key cannot sign its own certificate), issued
    /// by the service provider's signing key under the signing certificate's subject.
    /// </summary>
    public static X509Certificate2 EncryptionCertificate(XmlDecryptionKey encryptionKey, CertificateSubject subject, JwsSigningKey issuerKey, CertificateSubject issuer, int days)
    {
        var usage = encryptionKey.KeyType == "EC" ? KeyUsage.KeyAgreement : KeyUsage.KeyEncipherment;
        return Issue(encryptionKey.SubjectPublicKeyInfo(), subject, issuer, issuerKey, days, usage, false);
    }

    static X509Certificate2 Issue(byte[] spki, CertificateSubject subject, CertificateSubject issuer, JwsSigningKey signer, int days, int usage, bool tlsUsages)
    {
        if (days <= 0) days = 1095;
        var generator = new X509V3CertificateGenerator();
        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        serial[15] |= 1;
        generator.SetSerialNumber(new BigInteger(1, serial));
        generator.SetSubjectDN(Name(subject));
        generator.SetIssuerDN(Name(issuer));
        var notBefore = DateTime.UtcNow.AddSeconds(-60);
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(notBefore.AddDays(days));
        generator.SetPublicKey(PublicKeyFactory.CreateKey(spki));
        generator.AddExtension(X509Extensions.BasicConstraints, false, new BasicConstraints(false));
        generator.AddExtension(X509Extensions.KeyUsage, false, new KeyUsage(usage));
        if (tlsUsages)
            generator.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeID.id_kp_serverAuth, KeyPurposeID.id_kp_clientAuth));
        if (subject.Uris.Count > 0)
        {
            var names = subject.Uris.Select(uri => new GeneralName(GeneralName.UniformResourceIdentifier, uri)).ToArray();
            generator.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(names));
        }
        var factory = new Asn1SignatureFactory(CertificateSignature(signer), PrivateKeyFactory.CreateKey(signer.ExportPkcs8()), new SecureRandom());
        var made = generator.Generate(factory);
        return X509CertificateLoader.LoadCertificate(made.GetEncoded());
    }

    static string CertificateSignature(JwsSigningKey key) => key.Kty switch
    {
        "RSA" => "SHA256WITHRSA",
        "EC" => key.Curve switch { "P-384" => "SHA384WITHECDSA", "P-521" => "SHA512WITHECDSA", _ => "SHA256WITHECDSA" },
        "AKP" => key.AkpAlg!.ToUpperInvariant(),
        _ => throw new SamlException("config", "the " + key.Describe() + " key cannot sign a certificate here"),
    };

    static X509Name Name(CertificateSubject subject)
    {
        var oids = new List<DerObjectIdentifier> { X509Name.CN };
        var values = new List<string> { subject.CommonName };
        if (subject.Organization.Length > 0)
        {
            oids.Add(X509Name.O);
            values.Add(subject.Organization);
        }
        return new X509Name(oids, values);
    }
}
