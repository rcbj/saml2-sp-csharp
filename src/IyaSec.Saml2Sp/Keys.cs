// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IyaSec.Saml;

public sealed class KeyPair : IDisposable
{
    public string PrivateKeyPem { get; }
    public string CertificatePem { get; }
    public X509Certificate2 Certificate { get; }
    /// <summary>The key when it is RSA; null for the other key types (read <see cref="PrivateKeyPem"/>).</summary>
    public RSA PrivateKey { get; }

    internal KeyPair(string privateKeyPem, string certificatePem, X509Certificate2 certificate, RSA privateKey)
    {
        PrivateKeyPem = privateKeyPem;
        CertificatePem = certificatePem;
        Certificate = certificate;
        PrivateKey = privateKey;
    }

    public string Fingerprint256()
    {
        var sum = SHA256.HashData(Certificate.RawData);
        return string.Join(":", sum.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
    }

    public string ValidTo()
    {
        var stamp = Certificate.NotAfter.ToUniversalTime().ToString("MMM dd HH:mm:ss yyyy 'GMT'", CultureInfo.InvariantCulture);
        return stamp.Replace(" 0", "  ", StringComparison.Ordinal);
    }

    public void Dispose()
    {
        Certificate.Dispose();
        PrivateKey?.Dispose();
    }
}

/// <summary>
/// What a generated certificate names: its common name, an organization (empty:
/// none) and URIs for its subjectAltName (a service provider's entityID), so the
/// certificate says whose it is wherever it is listed.
/// </summary>
public sealed class CertificateSubject
{
    public string CommonName { get; }
    public string Organization { get; }
    public IReadOnlyList<string> Uris { get; }

    public CertificateSubject(string commonName, string? organization, IReadOnlyList<string>? uris)
    {
        CommonName = commonName;
        Organization = organization ?? "";
        Uris = uris ?? new List<string>();
    }

    /// <summary>The subject as a distinguished name: <c>CN=..., O=...</c>.</summary>
    public string Name() => Organization.Length > 0 ? "CN=" + CommonName + ", O=" + Organization : "CN=" + CommonName;
}

public static class Keys
{
    /// <summary>The organization <see cref="ServiceProviderSubject"/> names.</summary>
    public const string ServiceProviderOrganization = "saml2-sp";

    /// <summary>The common name <see cref="ServiceProviderSubject"/> falls back to.</summary>
    public const string DefaultServiceProviderName = "saml2-sp service provider";

    /// <summary>
    /// The subject <c>saml2-sp generate-keys</c> gives a service provider's key
    /// pair: <c>CN=&lt;commonName&gt;, O=saml2-sp</c>, and the entityID as a
    /// subjectAltName URI when it is a URI. Never a bare host name.
    /// </summary>
    public static CertificateSubject ServiceProviderSubject(string? commonName, string? entityId)
    {
        var cn = string.IsNullOrWhiteSpace(commonName) ? DefaultServiceProviderName : commonName.Trim();
        var entity = entityId ?? "";
        var uris = new List<string>();
        if (entity.Contains(':') && !entity.Any(char.IsWhiteSpace)) uris.Add(entity);
        return new CertificateSubject(cn, ServiceProviderOrganization, uris);
    }

    /// <summary>An RSA key and a self-signed certificate named <c>CN=&lt;commonName&gt;</c> only.</summary>
    public static KeyPair CreateSelfSignedKeyPair(string commonName, int days = 0, int bits = 0) =>
        CreateSelfSignedKeyPair(new CertificateSubject(commonName, "", new List<string>()), days, bits);

    /// <summary>
    /// <see cref="CreateSelfSignedKeyPair(string, int, int)"/> with a whole
    /// subject: the common name, an organization, and subjectAltName URIs.
    /// </summary>
    public static KeyPair CreateSelfSignedKeyPair(CertificateSubject subject, int days = 0, int bits = 0)
    {
        if (days <= 0) days = 1095;
        if (bits == 0) bits = 3072;
        var key = RSA.Create(bits);
        var notBefore = DateTimeOffset.UtcNow.AddSeconds(-60);
        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial.All(b => b == 0)) serial[15] = 1;
        // The builder encodes its names in reverse of the order they are added: the
        // organization first, so the DER (and openssl) reads CN=..., O=..., as Rust's.
        var name = new X500DistinguishedNameBuilder();
        if (subject.Organization.Length > 0) name.AddOrganizationName(subject.Organization);
        name.AddCommonName(subject.CommonName);
        var request = new CertificateRequest(name.Build(), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (subject.Uris.Count > 0)
        {
            var san = new SubjectAlternativeNameBuilder();
            foreach (var uri in subject.Uris)
            {
                if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed))
                    throw new SamlException("config", uri + " cannot be a subjectAltName URI");
                san.AddUri(parsed);
            }
            request.CertificateExtensions.Add(san.Build());
        }
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
        var oids = new OidCollection { new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var made = request.CreateSelfSigned(notBefore, notBefore.AddDays(days));
        var cert = X509CertificateLoader.LoadCertificate(made.Export(X509ContentType.Cert));
        made.Dispose();
        return new KeyPair(key.ExportPkcs8PrivateKeyPem(), cert.ExportCertificatePem(), cert, key);
    }

    /// <summary>The key types <c>saml2-sp generate-keys --key-type</c> makes, and the JWS algorithm each is generated for.</summary>
    public static readonly IReadOnlyDictionary<string, string> KeyTypes = new Dictionary<string, string>
    {
        ["rsa"] = "RS256",
        ["ec-p256"] = "ES256",
        ["ec-p384"] = "ES384",
        ["ec-p521"] = "ES512",
        ["ml-dsa-44"] = "ML-DSA-44",
        ["ml-dsa-65"] = "ML-DSA-65",
        ["ml-dsa-87"] = "ML-DSA-87",
        ["slh-dsa-sha2-128s"] = "SLH-DSA-SHA2-128s",
        ["slh-dsa-shake-128s"] = "SLH-DSA-SHAKE-128s",
    };

    /// <summary>
    /// A signing key of <paramref name="keyType"/> (one of <see cref="KeyTypes"/>) and a self-signed
    /// certificate. <c>rsa</c> is <see cref="CreateSelfSignedKeyPair(CertificateSubject, int, int)"/>.
    /// </summary>
    public static KeyPair CreateSelfSignedKeyPair(CertificateSubject subject, int days, string keyType, int bits = 0)
    {
        if (!KeyTypes.TryGetValue(keyType ?? "", out var alg))
            throw new SamlException("config", "the key type must be one of " + string.Join(", ", KeyTypes.Keys) + ", not " + keyType);
        if (keyType == "rsa") return CreateSelfSignedKeyPair(subject, days, bits);
        var key = JwsSigningKey.Generate(alg);
        var cert = XmlSigning.SelfSigned(key, subject, days);
        return new KeyPair(key.ExportPkcs8Pem(), cert.ExportCertificatePem(), cert, null!);
    }

    /// <summary>
    /// An ML-KEM encryption key (<c>ml-kem-512</c>, <c>ml-kem-768</c> or <c>ml-kem-1024</c>) and a
    /// certificate for it (keyUsage keyEncipherment), issued by the signing key pair
    /// <paramref name="issuer"/>, which <paramref name="issuerSubject"/> names. An ML-KEM key cannot
    /// sign its own certificate.
    /// </summary>
    public static KeyPair CreateEncryptionKeyPair(string kem, CertificateSubject subject, KeyPair issuer, CertificateSubject issuerSubject, int days = 0)
    {
        XmlDecryptionKey key;
        try
        {
            key = XmlDecryptionKey.GenerateMlKem(kem);
        }
        catch (ArgumentException ex)
        {
            throw new SamlException("config", ex.Message, ex);
        }
        var signer = JwsSigningKey.FromPem(issuer.PrivateKeyPem);
        var cert = XmlSigning.EncryptionCertificate(key, subject, signer, issuerSubject, days);
        return new KeyPair(key.ExportPkcs8Pem(), cert.ExportCertificatePem(), cert, null!);
    }

    internal static RSA LoadRsa(string pem)
    {
        try
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            return rsa;
        }
        catch (Exception ex) when (ex is not SamlException)
        {
            try
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(pem);
                throw new SamlException("config", "the private key is ec; an RSA key is required");
            }
            catch (SamlException)
            {
                throw;
            }
            catch
            {
                throw new SamlException("config", "the private key or certificate cannot be read: unrecognized private key", ex);
            }
        }
    }

    internal static X509Certificate2 LoadCertificate(string pem)
    {
        try
        {
            return X509Certificate2.CreateFromPem(pem);
        }
        catch (Exception ex)
        {
            throw new SamlException("config", "the private key or certificate cannot be read: " + ex.Message, ex);
        }
    }

    internal static bool SamePublic(byte[] subjectPublicKeyInfo, X509Certificate2 cert) =>
        cert.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(subjectPublicKeyInfo);

    internal static bool SamePublic(RSA key, X509Certificate2 cert)
    {
        using var pub = cert.GetRSAPublicKey();
        if (pub == null) return false;
        var left = key.ExportParameters(false);
        var right = pub.ExportParameters(false);
        return (left.Modulus ?? Array.Empty<byte>()).AsSpan().SequenceEqual(right.Modulus) &&
               (left.Exponent ?? Array.Empty<byte>()).AsSpan().SequenceEqual(right.Exponent);
    }

    internal static string CertBody(X509Certificate2 cert) => Convert.ToBase64String(cert.RawData);
}
