// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The same file in saml2-sp-csharp and wsfed-caep-csharp (only the usings, the namespace and the
// XmlError alias differ).

#nullable enable

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml;
using IyaSec.Saml;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Xunit;
using XmlError = IyaSec.Saml.SamlException;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// XML Encryption to the library: every iya-sts vector in <c>outbound/xmlenc</c> decrypts (ML-KEM,
/// RSA-OAEP, ECDH-ES), a wrong key or a changed octet fails with the one uniform error, and every
/// key algorithm and content cipher the library accepts round-trips through an encryptor written
/// apart from the library (<see cref="TestXmlEnc"/>). AES-CBC: refused unless allowed, and only the
/// last padding octet is read (XML Encryption section 5.2).
/// </summary>
public class XmlEncryptionTests
{
    static readonly string Dir = Path.Combine(AppContext.BaseDirectory, "outbound", "xmlenc");

    public static IEnumerable<object[]> Vectors() =>
        Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "outbound", "xmlenc"), "*.json").OrderBy(f => f, StringComparer.Ordinal).Select(f => new object[] { Path.GetFileName(f) });

    sealed record Vector(string Name, XmlDecryptionKey Key, X509Certificate2 Certificate, XmlElement Encrypted, string Plaintext, string Recipient, string Cipher);

    static Vector Load(string name)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Dir, name)));
        var root = doc.RootElement;
        var xml = new XmlDocument { PreserveWhitespace = true };
        xml.LoadXml(root.GetProperty("encrypted_xml").GetString()!);
        return new Vector(name, XmlDecryptionKey.FromPem(root.GetProperty("recipient_private_key_pem").GetString()!),
            X509Certificate2.CreateFromPem(root.GetProperty("recipient_certificate_pem").GetString()!), xml.DocumentElement!,
            root.GetProperty("plaintext_xml").GetString()!, root.GetProperty("recipient").GetString()!, root.GetProperty("cipher").GetString()!);
    }

    static string Uniform(Action call)
    {
        var err = Assert.Throws<XmlError>(call);
        Assert.Equal("decryption", err.Code);
        return err.Message;
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void EveryIyaStsVectorDecrypts(string name)
    {
        var vector = Load(name);
        Assert.True(vector.Key.Matches(vector.Certificate), name + ": the key is not the certificate's");
        Assert.Equal(vector.Plaintext, XmlDecryption.DecryptElement(vector.Encrypted, vector.Key, false));
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void EveryVectorFailsUniformlyWithAnotherKeyOrAChangedOctet(string name)
    {
        var vector = Load(name);
        using var other = Another(vector.Key);
        Assert.Equal(XmlDecryption.Uniform, Uniform(() => XmlDecryption.DecryptElement(vector.Encrypted, other, false)));
        foreach (var which in new[] { 0, 1 })
        {
            var copy = (XmlElement)vector.Encrypted.CloneNode(true);
            var values = copy.GetElementsByTagName("CipherValue", XmlDecryption.NsXenc).OfType<XmlElement>().ToList();
            var target = which == 0 ? values[^1] : values[0];
            var bytes = Convert.FromBase64String(target.InnerText);
            bytes[bytes.Length / 2] ^= 0x01;
            target.InnerText = Convert.ToBase64String(bytes);
            Assert.Equal(XmlDecryption.Uniform, Uniform(() => XmlDecryption.DecryptElement(copy, vector.Key, false)));
        }
    }

    [Fact]
    public void TheVectorsCoverEveryKeyTypeIyaStsEncryptsTo()
    {
        var recipients = Vectors().Select(row => Load((string)row[0]).Key.KeyType + "/" + Load((string)row[0]).Key.Kind).ToHashSet();
        foreach (var kind in new[] { "ML-KEM/ML-KEM-512", "ML-KEM/ML-KEM-768", "ML-KEM/ML-KEM-1024", "EC/EC P-256" })
            Assert.Contains(kind, recipients);
        Assert.Contains(recipients, kind => kind.StartsWith("RSA/", StringComparison.Ordinal));
    }

    static XmlDecryptionKey Another(XmlDecryptionKey key) => key.KeyType switch
    {
        "RSA" => XmlDecryptionKey.FromRsa(RSA.Create(2048)),
        "EC" => XmlDecryptionKey.FromEc(ECDsa.Create(key.Kind switch { "EC P-384" => ECCurve.NamedCurves.nistP384, "EC P-521" => ECCurve.NamedCurves.nistP521, _ => ECCurve.NamedCurves.nistP256 })),
        _ => XmlDecryptionKey.GenerateMlKem(key.KemName!),
    };

    // ------------------------------------------------------------------ every accepted algorithm

    public static IEnumerable<object[]> Recipients() => new[]
    {
        new object[] { "rsa" }, new object[] { "ec-p256" }, new object[] { "ec-p384" }, new object[] { "ec-p521" },
        new object[] { "ml-kem-512" }, new object[] { "ml-kem-768" }, new object[] { "ml-kem-1024" },
    };

    internal static XmlDecryptionKey KeyFor(string recipient) => recipient switch
    {
        "rsa" => XmlDecryptionKey.FromRsa(RSA.Create(2048)),
        "ec-p256" => XmlDecryptionKey.FromEc(ECDsa.Create(ECCurve.NamedCurves.nistP256)),
        "ec-p384" => XmlDecryptionKey.FromEc(ECDsa.Create(ECCurve.NamedCurves.nistP384)),
        "ec-p521" => XmlDecryptionKey.FromEc(ECDsa.Create(ECCurve.NamedCurves.nistP521)),
        _ => XmlDecryptionKey.GenerateMlKem(recipient),
    };

    [Theory]
    [MemberData(nameof(Recipients))]
    public void EveryContentCipherRoundTripsForEveryKeyType(string recipient)
    {
        using var key = KeyFor(recipient);
        const string plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\">x</saml:Assertion>";
        foreach (var cipher in XmlDecryption.GcmCiphers.Concat(XmlDecryption.CbcCiphers))
        {
            var cbc = XmlDecryption.CbcCiphers.Contains(cipher);
            var encrypted = TestXmlEnc.Encrypt(plain, key, cipher);
            Assert.Equal(plain, XmlDecryption.DecryptElement(encrypted, key, cbc));
            if (cbc) Assert.Contains("AES-CBC is refused", Assert.Throws<XmlError>(() => XmlDecryption.DecryptElement(encrypted, key, false)).Message);
        }
    }

    [Fact]
    public void EveryAcceptedAlgorithmHasAPassingTest()
    {
        var covered = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in Vectors())
        {
            var vector = Load((string)row[0]);
            if (XmlDecryption.DecryptElement(vector.Encrypted, vector.Key, false) != vector.Plaintext) continue;
            foreach (XmlElement method in vector.Encrypted.GetElementsByTagName("EncryptionMethod", XmlDecryption.NsXenc)) covered.Add(method.GetAttribute("Algorithm"));
            foreach (XmlElement method in vector.Encrypted.GetElementsByTagName("AgreementMethod", XmlDecryption.NsXenc)) covered.Add(method.GetAttribute("Algorithm"));
        }
        foreach (var row in Recipients())
        {
            using var key = KeyFor((string)row[0]);
            foreach (var cipher in XmlDecryption.GcmCiphers.Concat(XmlDecryption.CbcCiphers))
                foreach (var keyAlg in XmlDecryption.KeyAlgorithms(key))
                {
                    if (keyAlg == XmlDecryption.EcdhEs) continue;
                    var encrypted = TestXmlEnc.Encrypt("<a/>", key, cipher, keyAlg);
                    if (XmlDecryption.DecryptElement(encrypted, key, true) != "<a/>") continue;
                    covered.Add(cipher);
                    covered.Add(keyAlg);
                    if (key.KeyType == "EC") covered.Add(XmlDecryption.EcdhEs);
                }
        }
        var accepted = XmlDecryption.GcmCiphers.Concat(XmlDecryption.CbcCiphers)
            .Concat(new[] { "rsa", "ec-p256", "ml-kem-512", "ml-kem-768", "ml-kem-1024" }.SelectMany(r => XmlDecryption.KeyAlgorithms(KeyFor(r))));
        foreach (var uri in accepted.Distinct()) Assert.True(covered.Contains(uri), uri + " has no passing decryption test");
    }

    [Fact]
    public void OaepDecryptsAnyDigestAndMgfPairingAndALabel()
    {
        using var key = KeyFor("rsa");
        foreach (var (digest, mgf) in new[] { ("sha1", "sha1"), ("sha256", "sha256"), ("sha256", "sha1"), ("sha512", "sha256"), ("sha384", "sha512") })
        {
            var encrypted = TestXmlEnc.Encrypt("<a/>", key, "http://www.w3.org/2009/xmlenc11#aes256-gcm", XmlDecryption.RsaOaep, oaepDigest: digest, oaepMgf: mgf, oaepLabel: Encoding.ASCII.GetBytes("label"));
            Assert.Equal("<a/>", XmlDecryption.DecryptElement(encrypted, key, false));
        }
        var mgf1p = TestXmlEnc.Encrypt("<a/>", key, "http://www.w3.org/2009/xmlenc11#aes128-gcm", XmlDecryption.RsaOaepMgf1p, oaepDigest: "sha256", oaepMgf: "sha1");
        Assert.Equal("<a/>", XmlDecryption.DecryptElement(mgf1p, key, false));
    }

    // ------------------------------------------------------------------ CBC padding

    [Fact]
    public void CbcReadsOnlyTheLastPaddingOctet()
    {
        using var key = KeyFor("rsa");
        const string cipher = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
        // ISO 10126 padding (random octets, then the count), as Apache Santuario sends: accepted.
        var iso = TestXmlEnc.Encrypt("<a>iso</a>", key, cipher, padding: TestXmlEnc.Padding.Iso10126);
        Assert.Equal("<a>iso</a>", XmlDecryption.DecryptElement(iso, key, true));
        var pkcs = TestXmlEnc.Encrypt("<a>pkcs</a>", key, cipher, padding: TestXmlEnc.Padding.Pkcs7);
        Assert.Equal("<a>pkcs</a>", XmlDecryption.DecryptElement(pkcs, key, true));
        foreach (var bad in new[] { TestXmlEnc.Padding.Zero, TestXmlEnc.Padding.Seventeen })
        {
            var broken = TestXmlEnc.Encrypt("<a>bad</a>", key, cipher, padding: bad);
            Assert.Equal(XmlDecryption.Uniform, Uniform(() => XmlDecryption.DecryptElement(broken, key, true)));
        }
    }

    // ------------------------------------------------------------------ named refusals

    [Fact]
    public void RefusedAlgorithmsAreNamed()
    {
        using var rsa = KeyFor("rsa");
        var legacy = TestXmlEnc.Encrypt("<a/>", rsa, "http://www.w3.org/2009/xmlenc11#aes256-gcm");
        var method = legacy.GetElementsByTagName("EncryptionMethod", XmlDecryption.NsXenc).OfType<XmlElement>().Last();
        method.SetAttribute("Algorithm", "http://www.w3.org/2001/04/xmlenc#rsa-1_5");
        Assert.Contains("rsa-1_5, which this service provider's RSA-2048 key does not take", Assert.Throws<XmlError>(() => XmlDecryption.DecryptElement(legacy, rsa, false)).Message);

        using var kem = KeyFor("ml-kem-768");
        var other = TestXmlEnc.Encrypt("<a/>", KeyFor("ml-kem-512"), "http://www.w3.org/2009/xmlenc11#aes256-gcm");
        Assert.Contains("ml-kem-512, which this service provider's ML-KEM-768 key does not take", Assert.Throws<XmlError>(() => XmlDecryption.DecryptElement(other, kem, false)).Message);
        var wrongLength = TestXmlEnc.Encrypt("<a/>", kem, "http://www.w3.org/2009/xmlenc11#aes256-gcm", kemKeyLength: 16);
        Assert.Contains("KeyLength is not the 32 octets", Assert.Throws<XmlError>(() => XmlDecryption.DecryptElement(wrongLength, kem, false)).Message);
        var prf = TestXmlEnc.Encrypt("<a/>", kem, "http://www.w3.org/2009/xmlenc11#aes256-gcm", kemPrf: "http://www.w3.org/2001/04/xmldsig-more#hmac-md5");
        Assert.Contains("PRF http://www.w3.org/2001/04/xmldsig-more#hmac-md5 is not supported", Assert.Throws<XmlError>(() => XmlDecryption.DecryptElement(prf, kem, false)).Message);
        Assert.Contains("no encryption key is configured", Assert.Throws<XmlError>(() => XmlDecryption.DecryptElement(prf, null, false)).Message);
    }

    [Fact]
    public void KemPrfsSha384AndSha512AreRead()
    {
        using var kem = KeyFor("ml-kem-1024");
        foreach (var prf in new[] { "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512" })
            Assert.Equal("<a/>", XmlDecryption.DecryptElement(TestXmlEnc.Encrypt("<a/>", kem, "http://www.w3.org/2009/xmlenc11#aes128-gcm", kemPrf: prf), kem, false));
    }

    // ------------------------------------------------------------------ keys

    [Fact]
    public void EncryptionKeysAreCheckedWhenRead()
    {
        using var small = RSA.Create(1024);
        Assert.Contains("1024 bits; at least 2048", Assert.Throws<ArgumentException>(() => XmlDecryptionKey.FromPem(small.ExportPkcs8PrivateKeyPem())).Message);
        using var k1 = ECDsa.Create(ECCurve.CreateFromFriendlyName("secP256k1"));
        Assert.Contains("secp256k1; ECDH-ES needs P-256, P-384 or P-521", Assert.Throws<ArgumentException>(() => XmlDecryptionKey.FromPem(k1.ExportPkcs8PrivateKeyPem())).Message);
        using var brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        Assert.Contains("brainpoolP256r1", Assert.Throws<ArgumentException>(() => XmlDecryptionKey.FromPem(brainpool.ExportPkcs8PrivateKeyPem())).Message);
        var x25519 = "-----BEGIN PRIVATE KEY-----\n" + Convert.ToBase64String(Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(new X25519PrivateKeyParameters(new SecureRandom())).GetEncoded()) + "\n-----END PRIVATE KEY-----\n";
        Assert.Contains("X25519", Assert.Throws<ArgumentException>(() => XmlDecryptionKey.FromPem(x25519)).Message);
        foreach (var name in new[] { "ml-kem-512", "ml-kem-768", "ml-kem-1024" })
        {
            using var made = XmlDecryptionKey.GenerateMlKem(name);
            using var again = XmlDecryptionKey.FromPem(made.ExportPkcs8Pem());
            Assert.Equal(made.SubjectPublicKeyInfo(), again.SubjectPublicKeyInfo());
            var encrypted = TestXmlEnc.Encrypt("<a/>", made, "http://www.w3.org/2009/xmlenc11#aes256-gcm");
            Assert.Equal("<a/>", XmlDecryption.DecryptElement(encrypted, again, false));
        }
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Equal("EC P-384", XmlDecryptionKey.FromPem(ec.ExportECPrivateKeyPem()).Kind);
        using var rsa = RSA.Create(3072);
        Assert.Equal("RSA-3072", XmlDecryptionKey.FromPem(rsa.ExportRSAPrivateKeyPem()).Kind);
    }
}

/// <summary>
/// A test-side XML Encryption encryptor, written apart from the library from XML Encryption 1.1 and
/// draft-eastlake-rfc9231bis-xmlsec-uris (the KEM with HKDF), in the shape iya-sts sends.
/// </summary>
static class TestXmlEnc
{
    public enum Padding { Pkcs7, Iso10126, Zero, Seventeen }

    const string Xenc = "http://www.w3.org/2001/04/xmlenc#";
    const string Xenc11 = "http://www.w3.org/2009/xmlenc11#";
    const string Ds = "http://www.w3.org/2000/09/xmldsig#";

    public static XmlElement Encrypt(string plaintext, XmlDecryptionKey recipient, string cipher, string? keyAlg = null,
        Padding padding = Padding.Pkcs7, string oaepDigest = "sha256", string oaepMgf = "sha256", byte[]? oaepLabel = null,
        int? kemKeyLength = null, string kemPrf = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")
    {
        var keyLength = cipher.Contains("128", StringComparison.Ordinal) ? 16 : cipher.Contains("192", StringComparison.Ordinal) ? 24 : 32;
        byte[] cek;
        string keyXml;
        var spki = recipient.SubjectPublicKeyInfo();
        if (recipient.KeyType == "RSA")
        {
            keyAlg ??= XmlDecryption.RsaOaep;
            cek = RandomNumberGenerator.GetBytes(keyLength);
            var engine = new OaepEncoding(new RsaEngine(), Digest(oaepDigest), Digest(keyAlg == XmlDecryption.RsaOaepMgf1p ? "sha1" : oaepMgf), oaepLabel);
            engine.Init(true, new ParametersWithRandom(PublicKeyFactory.CreateKey(spki), new SecureRandom()));
            var wrapped = engine.ProcessBlock(cek, 0, cek.Length);
            var label = oaepLabel == null ? "" : "<xenc:OAEPparams>" + Convert.ToBase64String(oaepLabel) + "</xenc:OAEPparams>";
            var mgf = keyAlg == XmlDecryption.RsaOaep ? "<xenc11:MGF xmlns:xenc11=\"" + Xenc11 + "\" Algorithm=\"" + Xenc11 + "mgf1" + oaepMgf + "\"/>" : "";
            keyXml = "<xenc:EncryptionMethod Algorithm=\"" + keyAlg + "\"><ds:DigestMethod Algorithm=\"" + DigestUri(oaepDigest) + "\"/>" + mgf + label + "</xenc:EncryptionMethod>" +
                     "<xenc:CipherData><xenc:CipherValue>" + Convert.ToBase64String(wrapped) + "</xenc:CipherValue></xenc:CipherData>";
        }
        else if (recipient.KeyType == "EC")
        {
            keyAlg ??= "http://www.w3.org/2001/04/xmlenc#kw-aes256";
            var kekLength = keyAlg.EndsWith("128", StringComparison.Ordinal) ? 16 : keyAlg.EndsWith("192", StringComparison.Ordinal) ? 24 : 32;
            using var recipientKey = ECDiffieHellman.Create();
            recipientKey.ImportSubjectPublicKeyInfo(spki, out _);
            var curve = recipientKey.ExportParameters(false).Curve;
            using var ephemeral = ECDiffieHellman.Create(curve);
            var z = ephemeral.DeriveRawSecretAgreement(recipientKey.PublicKey);
            var algorithmId = Encoding.ASCII.GetBytes(keyAlg);
            var otherInfo = algorithmId; // PartyUInfo and PartyVInfo are empty bit strings ("00")
            var kek = Kdf(z, otherInfo, kekLength);
            cek = RandomNumberGenerator.GetBytes(keyLength);
            var wrap = new AesWrapEngine();
            wrap.Init(true, new KeyParameter(kek));
            var wrapped = wrap.Wrap(cek, 0, cek.Length);
            var q = ephemeral.ExportParameters(false).Q;
            var point = new byte[] { 4 }.Concat(q.X!).Concat(q.Y!).ToArray();
            var oid = recipientKey.ExportParameters(false).Curve.Oid.Value ?? (q.X!.Length == 32 ? "1.2.840.10045.3.1.7" : q.X.Length == 48 ? "1.3.132.0.34" : "1.3.132.0.35");
            keyXml = "<xenc:EncryptionMethod Algorithm=\"" + keyAlg + "\"/>" +
                     "<ds:KeyInfo><xenc:AgreementMethod Algorithm=\"" + Xenc11 + "ECDH-ES\"><xenc11:KeyDerivationMethod xmlns:xenc11=\"" + Xenc11 + "\" Algorithm=\"" + Xenc11 + "ConcatKDF\">" +
                     "<xenc11:ConcatKDFParams AlgorithmID=\"00" + Convert.ToHexString(algorithmId) + "\" PartyUInfo=\"00\" PartyVInfo=\"00\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>" +
                     "<xenc:OriginatorKeyInfo><ds:KeyValue><dsig11:ECKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\"><dsig11:NamedCurve URI=\"urn:oid:" + oid + "\"/><dsig11:PublicKey>" + Convert.ToBase64String(point) + "</dsig11:PublicKey></dsig11:ECKeyValue></ds:KeyValue></xenc:OriginatorKeyInfo></xenc:AgreementMethod></ds:KeyInfo>" +
                     "<xenc:CipherData><xenc:CipherValue>" + Convert.ToBase64String(wrapped) + "</xenc:CipherValue></xenc:CipherData>";
        }
        else
        {
            var kemUri = keyAlg ?? XmlDecryption.KemPrefix + recipient.KemName;
            var publicKey = (MLKemPublicKeyParameters)PublicKeyFactory.CreateKey(spki);
            var encapsulator = new MLKemEncapsulator(publicKey.Parameters);
            encapsulator.Init(new ParametersWithRandom(publicKey, new SecureRandom()));
            var ct = new byte[encapsulator.EncapsulationLength];
            var ss = new byte[encapsulator.SecretLength];
            encapsulator.Encapsulate(ct, 0, ct.Length, ss, 0, ss.Length);
            var info = Encoding.ASCII.GetBytes(kemUri + "|" + cipher);
            var hash = kemPrf.EndsWith("384", StringComparison.Ordinal) ? HashAlgorithmName.SHA384 : kemPrf.EndsWith("512", StringComparison.Ordinal) ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
            cek = HKDF.DeriveKey(hash, ss, keyLength, Array.Empty<byte>(), info);
            keyXml = "<xenc:EncryptionMethod Algorithm=\"" + kemUri + "\"><xenc11:KeyDerivationMethod xmlns:xenc11=\"" + Xenc11 + "\" Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hkdf\">" +
                     "<dsig-more:HKDFParams xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\"><dsig-more:PRF Algorithm=\"" + kemPrf + "\"/><dsig-more:Info>" + Convert.ToBase64String(info) + "</dsig-more:Info>" +
                     "<dsig-more:KeyLength>" + (kemKeyLength ?? keyLength) + "</dsig-more:KeyLength></dsig-more:HKDFParams></xenc11:KeyDerivationMethod></xenc:EncryptionMethod>" +
                     "<xenc:CipherData><xenc:CipherValue>" + Convert.ToBase64String(ct) + "</xenc:CipherValue></xenc:CipherData>";
        }
        var plain = Encoding.UTF8.GetBytes(plaintext);
        byte[] blob;
        if (cipher.Contains("gcm", StringComparison.Ordinal))
        {
            var iv = RandomNumberGenerator.GetBytes(12);
            var body = new byte[plain.Length];
            var tag = new byte[16];
            using (var gcm = new AesGcm(cek, 16)) gcm.Encrypt(iv, plain, body, tag);
            blob = iv.Concat(body).Concat(tag).ToArray();
        }
        else
        {
            var iv = RandomNumberGenerator.GetBytes(16);
            var count = 16 - plain.Length % 16;
            var pad = padding switch
            {
                Padding.Iso10126 => RandomNumberGenerator.GetBytes(count - 1).Append((byte)count).ToArray(),
                Padding.Zero => Enumerable.Repeat((byte)0, count).ToArray(),
                Padding.Seventeen => Enumerable.Repeat((byte)count, count - 1).Append((byte)17).ToArray(),
                _ => Enumerable.Repeat((byte)count, count).ToArray(),
            };
            using var aes = Aes.Create();
            aes.Key = cek;
            blob = iv.Concat(aes.EncryptCbc(plain.Concat(pad).ToArray(), iv, PaddingMode.None)).ToArray();
        }
        var xml = "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmlns:xenc=\"" + Xenc + "\" Type=\"" + Xenc + "Element\">" +
                  "<xenc:EncryptionMethod Algorithm=\"" + cipher + "\"/><ds:KeyInfo xmlns:ds=\"" + Ds + "\"><xenc:EncryptedKey>" + keyXml + "</xenc:EncryptedKey></ds:KeyInfo>" +
                  "<xenc:CipherData><xenc:CipherValue>" + Convert.ToBase64String(blob) + "</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>";
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(xml);
        return doc.DocumentElement!;
    }

    static byte[] Kdf(byte[] z, byte[] otherInfo, int length)
    {
        var output = new List<byte>();
        for (var counter = 1; output.Count < length; counter++)
            output.AddRange(SHA256.HashData(new byte[] { 0, 0, 0, (byte)counter }.Concat(z).Concat(otherInfo).ToArray()));
        return output.Take(length).ToArray();
    }

    static IDigest Digest(string name) => name switch
    {
        "sha1" => new Sha1Digest(),
        "sha384" => new Sha384Digest(),
        "sha512" => new Sha512Digest(),
        _ => new Sha256Digest(),
    };

    static string DigestUri(string name) => name switch
    {
        "sha1" => "http://www.w3.org/2000/09/xmldsig#sha1",
        "sha384" => "http://www.w3.org/2001/04/xmldsig-more#sha384",
        "sha512" => "http://www.w3.org/2001/04/xmlenc#sha512",
        _ => "http://www.w3.org/2001/04/xmlenc#sha256",
    };
}
