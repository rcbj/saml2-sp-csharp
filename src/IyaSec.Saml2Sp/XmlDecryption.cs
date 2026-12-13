// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The same file in saml2-sp-csharp and wsfed-caep-csharp (only the namespace and the XmlError alias
// differ): change it in both.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using XmlError = IyaSec.Saml.SamlException;

namespace IyaSec.Saml;

/// <summary>
/// A private key that decrypts XML Encryption (the content key sent in an <c>xenc:EncryptedKey</c>):
/// RSA of 2048 bits or more (RSA-OAEP), EC on P-256, P-384 or P-521 (ECDH-ES key agreement with
/// ConcatKDF and AES key wrap, XML Encryption 1.1), or ML-KEM-512, -768 or -1024 (the
/// draft-eastlake-rfc9231bis-xmlsec-uris KEM URIs with HKDF; nothing is wrapped).
/// </summary>
public sealed class XmlDecryptionKey : IDisposable
{
    internal RSA? Rsa { get; private init; }
    internal ECDiffieHellman? Ecdh { get; private init; }
    internal string? CurveOid { get; private init; }
    internal MLKemPrivateKeyParameters? MlKem { get; private init; }

    /// <summary><c>RSA</c>, <c>EC</c> or <c>ML-KEM</c>.</summary>
    public string KeyType { get; private init; } = "";

    /// <summary>The key for messages: <c>RSA-3072</c>, <c>EC P-256</c>, <c>ML-KEM-768</c>.</summary>
    public string Kind { get; private init; } = "";

    /// <summary>For ML-KEM: <c>ml-kem-512</c>, <c>ml-kem-768</c> or <c>ml-kem-1024</c>.</summary>
    public string? KemName { get; private init; }

    internal static readonly Dictionary<string, string> Curves = new(StringComparer.Ordinal)
    {
        ["1.2.840.10045.3.1.7"] = "P-256",
        ["1.3.132.0.34"] = "P-384",
        ["1.3.132.0.35"] = "P-521",
    };

    internal static readonly Dictionary<string, (string Name, MLKemParameters Parameters, int Ciphertext)> Kems = new(StringComparer.Ordinal)
    {
        ["2.16.840.1.101.3.4.4.1"] = ("ml-kem-512", MLKemParameters.ml_kem_512, 768),
        ["2.16.840.1.101.3.4.4.2"] = ("ml-kem-768", MLKemParameters.ml_kem_768, 1088),
        ["2.16.840.1.101.3.4.4.3"] = ("ml-kem-1024", MLKemParameters.ml_kem_1024, 1568),
    };

    /// <summary>Reads a PEM private key (PKCS #8, PKCS #1 RSA or SEC 1 EC). Throws <see cref="ArgumentException"/>.</summary>
    public static XmlDecryptionKey FromPem(string pem)
    {
        var match = Regex.Match(pem ?? "", "-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \\1-----", RegexOptions.Singleline);
        if (!match.Success) throw new ArgumentException("the encryption key is not a PEM private key");
        byte[] der;
        try
        {
            der = Convert.FromBase64String(Regex.Replace(match.Groups[2].Value, "\\s", ""));
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("the encryption key is not valid PEM", ex);
        }
        switch (match.Groups[1].Value)
        {
            case "RSA PRIVATE KEY":
            {
                var rsa = RSA.Create();
                rsa.ImportRSAPrivateKey(der, out _);
                return FromRsa(rsa);
            }
            case "EC PRIVATE KEY":
            {
                var ec = ECDiffieHellman.Create();
                ec.ImportECPrivateKey(der, out _);
                return FromEcdh(ec);
            }
            case "PRIVATE KEY":
                return FromPkcs8(der);
            default:
                throw new ArgumentException("the encryption key is a PEM " + match.Groups[1].Value + ", not a private key");
        }
    }

    /// <summary>Reads a PKCS #8 PrivateKeyInfo.</summary>
    public static XmlDecryptionKey FromPkcs8(byte[] der)
    {
        PrivateKeyInfo info;
        try
        {
            info = PrivateKeyInfo.GetInstance(der);
        }
        catch (Exception ex)
        {
            throw new ArgumentException("the encryption key is not a PKCS #8 private key", ex);
        }
        var oid = info.PrivateKeyAlgorithm.Algorithm.Id;
        if (oid == "1.2.840.113549.1.1.1")
        {
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(der, out _);
            return FromRsa(rsa);
        }
        if (oid == "1.2.840.10045.2.1")
        {
            var curve = info.PrivateKeyAlgorithm.Parameters is Org.BouncyCastle.Asn1.DerObjectIdentifier named ? named.Id : "";
            if (!Curves.ContainsKey(curve))
                throw new ArgumentException("the encryption key is on " + CurveName(curve) + "; ECDH-ES needs P-256, P-384 or P-521");
            var ec = ECDiffieHellman.Create();
            ec.ImportPkcs8PrivateKey(der, out _);
            return FromEcdh(ec);
        }
        if (Kems.TryGetValue(oid, out var kem))
        {
            var key = (MLKemPrivateKeyParameters)PrivateKeyFactory.CreateKey(info);
            return FromMlKem(key);
        }
        if (oid is "1.3.101.110" or "1.3.101.111")
            throw new ArgumentException("the encryption key is " + (oid.EndsWith("110", StringComparison.Ordinal) ? "X25519" : "X448") + "; XML Encryption to an SP uses RSA, EC P-256/384/521 or ML-KEM");
        throw new ArgumentException("the encryption key's algorithm " + oid + " is not RSA, EC or ML-KEM");
    }

    /// <summary>An RSA key of at least 2048 bits.</summary>
    public static XmlDecryptionKey FromRsa(RSA rsa)
    {
        if (rsa.KeySize < SignatureAlgorithms.MinRsaBits)
            throw new ArgumentException("the RSA encryption key has " + rsa.KeySize + " bits; at least " + SignatureAlgorithms.MinRsaBits + " are required");
        return new XmlDecryptionKey { Rsa = rsa, KeyType = "RSA", Kind = "RSA-" + rsa.KeySize };
    }

    /// <summary>An EC key on P-256, P-384 or P-521 (an ECDSA key's parameters, for an SP that has one key pair).</summary>
    public static XmlDecryptionKey FromEc(ECDsa ec) => FromEcdh(ECDiffieHellman.Create(ec.ExportParameters(true)));

    static XmlDecryptionKey FromEcdh(ECDiffieHellman ec)
    {
        var parameters = ec.ExportParameters(false);
        var oid = parameters.Curve.Oid?.Value ?? "";
        if (oid.Length == 0 && parameters.Curve.Oid?.FriendlyName is { } friendly)
            oid = friendly switch { "nistP256" or "ECDSA_P256" => "1.2.840.10045.3.1.7", "nistP384" or "ECDSA_P384" => "1.3.132.0.34", "nistP521" or "ECDSA_P521" => "1.3.132.0.35", _ => "" };
        if (!Curves.TryGetValue(oid, out var name))
            throw new ArgumentException("the encryption key is on " + CurveName(oid) + "; ECDH-ES needs P-256, P-384 or P-521");
        return new XmlDecryptionKey { Ecdh = ec, CurveOid = oid, KeyType = "EC", Kind = "EC " + name };
    }

    /// <summary>An ML-KEM private key.</summary>
    public static XmlDecryptionKey FromMlKem(MLKemPrivateKeyParameters key)
    {
        var name = Kems.Values.First(kem => kem.Parameters.Name == key.Parameters.Name).Name;
        return new XmlDecryptionKey { MlKem = key, KeyType = "ML-KEM", Kind = name.ToUpperInvariant(), KemName = name };
    }

    /// <summary>A new ML-KEM key: <c>ml-kem-512</c>, <c>ml-kem-768</c> or <c>ml-kem-1024</c>.</summary>
    public static XmlDecryptionKey GenerateMlKem(string name)
    {
        var kem = Kems.Values.FirstOrDefault(item => item.Name == (name ?? "").ToLowerInvariant());
        if (kem.Name == null) throw new ArgumentException("the KEM must be ml-kem-512, ml-kem-768 or ml-kem-1024, not " + name);
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(new SecureRandom(), kem.Parameters));
        return FromMlKem((MLKemPrivateKeyParameters)generator.GenerateKeyPair().Private);
    }

    /// <summary>The DER SubjectPublicKeyInfo of the public key.</summary>
    public byte[] SubjectPublicKeyInfo()
    {
        if (Rsa != null) return Rsa.ExportSubjectPublicKeyInfo();
        if (Ecdh != null) return Ecdh.ExportSubjectPublicKeyInfo();
        return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(MlKem!.GetPublicKey()).GetDerEncoded();
    }

    /// <summary>Whether <paramref name="certificate"/> carries this key's public key.</summary>
    public bool Matches(X509Certificate2 certificate) =>
        certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(SubjectPublicKeyInfo());

    /// <summary>The private key as PKCS #8 PEM.</summary>
    public string ExportPkcs8Pem()
    {
        if (Rsa != null) return Rsa.ExportPkcs8PrivateKeyPem();
        if (Ecdh != null) return Ecdh.ExportPkcs8PrivateKeyPem();
        var der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(MlKem!).GetEncoded();
        return PemEncoding.WriteString("PRIVATE KEY", der) + "\n";
    }

    internal static string CurveName(string oid)
    {
        if (oid.Length == 0) return "an unnamed curve";
        try
        {
            var name = ECNamedCurveTable.GetName(new Org.BouncyCastle.Asn1.DerObjectIdentifier(oid));
            return name ?? oid;
        }
        catch (Exception)
        {
            return oid;
        }
    }

    public void Dispose()
    {
        Rsa?.Dispose();
        Ecdh?.Dispose();
    }
}

/// <summary>
/// Decrypts an XML Encryption <c>xenc:EncryptedData</c> (an EncryptedAssertion, EncryptedID or
/// EncryptedAttribute, or a WS-Trust encrypted token) with an <see cref="XmlDecryptionKey"/>.
/// Content: AES-GCM (128/192/256); AES-CBC only when allowed. Every failure that depends on the
/// ciphertext or the key (wrong key, bad tag, bad padding, bad lengths) is the one error
/// <see cref="Uniform"/>; a refused algorithm, which the sender names in the clear, is named.
/// </summary>
public static class XmlDecryption
{
    /// <summary>The one message for a ciphertext that does not decrypt.</summary>
    public const string Uniform = "the encrypted content could not be decrypted";

    internal const string NsXenc = "http://www.w3.org/2001/04/xmlenc#";
    internal const string NsXenc11 = "http://www.w3.org/2009/xmlenc11#";
    internal const string NsDsig = "http://www.w3.org/2000/09/xmldsig#";
    internal const string NsDsig11 = "http://www.w3.org/2009/xmldsig11#";
    internal const string NsDsigMore2021 = "http://www.w3.org/2021/04/xmldsig-more#";

    public const string RsaOaepMgf1p = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
    public const string RsaOaep = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
    public const string EcdhEs = "http://www.w3.org/2009/xmlenc11#ECDH-ES";
    public const string ConcatKdf = "http://www.w3.org/2009/xmlenc11#ConcatKDF";
    public const string Hkdf = "http://www.w3.org/2021/04/xmldsig-more#hkdf";
    public const string KemPrefix = "http://www.w3.org/2026/08/xmldsig-more#";

    sealed record Cipher(string Name, bool Gcm, int KeyLength);

    static readonly Dictionary<string, Cipher> Ciphers = new(StringComparer.Ordinal)
    {
        ["http://www.w3.org/2009/xmlenc11#aes128-gcm"] = new("aes128-gcm", true, 16),
        ["http://www.w3.org/2009/xmlenc11#aes192-gcm"] = new("aes192-gcm", true, 24),
        ["http://www.w3.org/2009/xmlenc11#aes256-gcm"] = new("aes256-gcm", true, 32),
        ["http://www.w3.org/2001/04/xmlenc#aes128-cbc"] = new("aes128-cbc", false, 16),
        ["http://www.w3.org/2001/04/xmlenc#aes192-cbc"] = new("aes192-cbc", false, 24),
        ["http://www.w3.org/2001/04/xmlenc#aes256-cbc"] = new("aes256-cbc", false, 32),
    };

    static readonly Dictionary<string, int> KeyWraps = new(StringComparer.Ordinal)
    {
        ["http://www.w3.org/2001/04/xmlenc#kw-aes128"] = 16,
        ["http://www.w3.org/2001/04/xmlenc#kw-aes192"] = 24,
        ["http://www.w3.org/2001/04/xmlenc#kw-aes256"] = 32,
    };

    static readonly Dictionary<string, string> Digests = new(StringComparer.Ordinal)
    {
        ["http://www.w3.org/2000/09/xmldsig#sha1"] = "SHA1",
        ["http://www.w3.org/2001/04/xmlenc#sha256"] = "SHA256",
        ["http://www.w3.org/2001/04/xmldsig-more#sha384"] = "SHA384",
        ["http://www.w3.org/2001/04/xmlenc#sha512"] = "SHA512",
    };

    static readonly Dictionary<string, string> Mgfs = new(StringComparer.Ordinal)
    {
        ["http://www.w3.org/2009/xmlenc11#mgf1sha1"] = "SHA1",
        ["http://www.w3.org/2009/xmlenc11#mgf1sha224"] = "SHA224",
        ["http://www.w3.org/2009/xmlenc11#mgf1sha256"] = "SHA256",
        ["http://www.w3.org/2009/xmlenc11#mgf1sha384"] = "SHA384",
        ["http://www.w3.org/2009/xmlenc11#mgf1sha512"] = "SHA512",
    };

    static readonly Dictionary<string, HashAlgorithmName> Prfs = new(StringComparer.Ordinal)
    {
        ["http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"] = HashAlgorithmName.SHA256,
        ["http://www.w3.org/2001/04/xmldsig-more#hmac-sha384"] = HashAlgorithmName.SHA384,
        ["http://www.w3.org/2001/04/xmldsig-more#hmac-sha512"] = HashAlgorithmName.SHA512,
    };

    /// <summary>The content ciphers always accepted (AES-GCM).</summary>
    public static readonly IReadOnlyList<string> GcmCiphers = Ciphers.Where(item => item.Value.Gcm).Select(item => item.Key).ToArray();

    /// <summary>The content ciphers accepted only when CBC is allowed.</summary>
    public static readonly IReadOnlyList<string> CbcCiphers = Ciphers.Where(item => !item.Value.Gcm).Select(item => item.Key).ToArray();

    /// <summary>The key transport, agreement or KEM URIs a key accepts (what SP metadata advertises).</summary>
    public static IReadOnlyList<string> KeyAlgorithms(XmlDecryptionKey key) => key.KeyType switch
    {
        "RSA" => new[] { RsaOaep, RsaOaepMgf1p },
        "EC" => KeyWraps.Keys.Reverse().Append(EcdhEs).ToArray(),
        _ => new[] { KemPrefix + key.KemName },
    };

    /// <summary>
    /// Decrypts <paramref name="encrypted"/> (an <c>xenc:EncryptedData</c>, or an element that holds
    /// one) and returns the plaintext XML.
    /// </summary>
    public static string DecryptElement(XmlElement encrypted, XmlDecryptionKey? key, bool allowCbc)
    {
        var data = Same(encrypted, NsXenc, "EncryptedData") ? encrypted : Descendants(encrypted, NsXenc, "EncryptedData").FirstOrDefault();
        if (data == null) throw Fail("<" + encrypted.LocalName + "> has no EncryptedData");
        if (key == null) throw Fail("the content is encrypted, and no encryption key is configured");
        var method = Child(data, NsXenc, "EncryptionMethod");
        var alg = method == null ? "" : Attr(method, "Algorithm");
        if (!Ciphers.TryGetValue(alg, out var cipher))
            throw Fail("the content is encrypted with " + OrNone(alg) + ", which is not supported");
        if (!cipher.Gcm && !allowCbc)
            throw Fail("the content is encrypted with " + cipher.Name + "; AES-CBC is refused unless it is allowed (allowCbcEncryption)");
        var candidates = Descendants(encrypted, NsXenc, "EncryptedKey");
        if (candidates.Count == 0) throw Fail("<" + encrypted.LocalName + "> carries no EncryptedKey");
        var encryptedKey = candidates.FirstOrDefault(item => Fits(item, key));
        if (encryptedKey == null)
        {
            var named = Child(candidates[0], NsXenc, "EncryptionMethod");
            throw Fail("the content key is sent with " + OrNone(named == null ? "" : Attr(named, "Algorithm")) + ", which this service provider's " + key.Kind + " key does not take");
        }
        var contentKey = ContentKey(encryptedKey, key, alg, cipher.KeyLength);
        try
        {
            if (contentKey.Length != cipher.KeyLength) throw new CryptographicException("content key length");
            var blob = B64(Child(Child(data, NsXenc, "CipherData"), NsXenc, "CipherValue"));
            return Encoding.UTF8.GetString(cipher.Gcm ? Gcm(contentKey, blob) : Cbc(contentKey, blob));
        }
        catch (Exception ex) when (ex is not XmlError)
        {
            throw Fail(Uniform, ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    static bool Fits(XmlElement encryptedKey, XmlDecryptionKey key)
    {
        var method = Child(encryptedKey, NsXenc, "EncryptionMethod");
        var alg = method == null ? "" : Attr(method, "Algorithm");
        return key.KeyType switch
        {
            "RSA" => alg is RsaOaep or RsaOaepMgf1p,
            "EC" => KeyWraps.ContainsKey(alg) && AgreementOf(encryptedKey) != null,
            _ => alg == KemPrefix + key.KemName,
        };
    }

    static XmlElement? AgreementOf(XmlElement encryptedKey)
    {
        var info = Child(encryptedKey, NsDsig, "KeyInfo");
        return info == null ? null : Child(info, NsXenc, "AgreementMethod");
    }

    static byte[] ContentKey(XmlElement encryptedKey, XmlDecryptionKey key, string contentAlg, int contentKeyLength) => key.KeyType switch
    {
        "RSA" => OaepUnwrap(encryptedKey, key.Rsa!),
        "EC" => EcdhUnwrap(encryptedKey, key),
        _ => KemDerive(encryptedKey, key, contentAlg, contentKeyLength),
    };

    // ------------------------------------------------------------------ RSA-OAEP

    static byte[] OaepUnwrap(XmlElement encryptedKey, RSA rsa)
    {
        var method = Child(encryptedKey, NsXenc, "EncryptionMethod")!;
        var alg = Attr(method, "Algorithm");
        var digest = "SHA1";
        var digestMethod = Child(method, NsDsig, "DigestMethod");
        if (digestMethod != null && !Digests.TryGetValue(Attr(digestMethod, "Algorithm"), out digest!))
            throw Fail("the OAEP digest " + OrNone(Attr(digestMethod, "Algorithm")) + " is not supported");
        // rsa-oaep-mgf1p always masks with MGF1-SHA1; xmlenc11#rsa-oaep names its MGF (SHA-1 when absent).
        var mgf = "SHA1";
        var mgfElement = alg == RsaOaep ? Child(method, NsXenc11, "MGF") : null;
        if (mgfElement != null && !Mgfs.TryGetValue(Attr(mgfElement, "Algorithm"), out mgf!))
            throw Fail("the OAEP mask generation function " + OrNone(Attr(mgfElement, "Algorithm")) + " is not supported");
        var labelElement = Child(method, NsXenc, "OAEPparams");
        try
        {
            var label = labelElement == null ? null : B64(labelElement);
            var blob = B64(Child(Child(encryptedKey, NsXenc, "CipherData"), NsXenc, "CipherValue"));
            // BouncyCastle's OAEP takes the digest and the MGF1 hash separately, so any pairing the
            // sender names decrypts (.NET's RSAEncryptionPadding ties them together).
            var engine = new OaepEncoding(new RsaBlindedEngine(), DigestFor(digest), DigestFor(mgf), label);
            engine.Init(false, DotNetUtilities.GetRsaKeyPair(rsa).Private);
            return engine.ProcessBlock(blob, 0, blob.Length);
        }
        catch (Exception ex) when (ex is not XmlError)
        {
            throw Fail(Uniform, ex);
        }
    }

    static IDigest DigestFor(string name) => name switch
    {
        "SHA224" => new Sha224Digest(),
        "SHA256" => new Sha256Digest(),
        "SHA384" => new Sha384Digest(),
        "SHA512" => new Sha512Digest(),
        _ => new Sha1Digest(),
    };

    // ------------------------------------------------------------------ ECDH-ES + ConcatKDF + AES-KW

    static byte[] EcdhUnwrap(XmlElement encryptedKey, XmlDecryptionKey key)
    {
        var wrap = Attr(Child(encryptedKey, NsXenc, "EncryptionMethod")!, "Algorithm");
        var kekLength = KeyWraps[wrap];
        var agreement = AgreementOf(encryptedKey)!;
        if (Attr(agreement, "Algorithm") != EcdhEs)
            throw Fail("the key agreement " + OrNone(Attr(agreement, "Algorithm")) + " is not supported; ECDH-ES is");
        var derivation = Child(agreement, NsXenc11, "KeyDerivationMethod");
        if (derivation == null || Attr(derivation, "Algorithm") != ConcatKdf)
            throw Fail("the ECDH-ES key derivation " + OrNone(derivation == null ? "" : Attr(derivation, "Algorithm")) + " is not supported; ConcatKDF is");
        var parameters = Child(derivation, NsXenc11, "ConcatKDFParams") ?? throw Fail("the ConcatKDF has no ConcatKDFParams");
        var digestMethod = Child(parameters, NsDsig, "DigestMethod");
        if (digestMethod == null || !Digests.TryGetValue(Attr(digestMethod, "Algorithm"), out var digest) || digest == "SHA1")
            throw Fail("the ConcatKDF digest " + OrNone(digestMethod == null ? "" : Attr(digestMethod, "Algorithm")) + " is not supported (SHA-256, SHA-384 or SHA-512)");
        var otherInfo = new List<byte>();
        foreach (var name in new[] { "AlgorithmID", "PartyUInfo", "PartyVInfo", "SuppPubInfo", "SuppPrivInfo" })
        {
            var value = parameters.GetAttribute(name);
            if (value.Length == 0)
            {
                if (name is "AlgorithmID" or "PartyUInfo" or "PartyVInfo") throw Fail("the ConcatKDFParams has no " + name);
                continue;
            }
            otherInfo.AddRange(BitString(value, name));
        }
        var originator = Child(agreement, NsXenc, "OriginatorKeyInfo");
        var keyValue = originator == null ? null : Child(Child(originator, NsDsig, "KeyValue"), NsDsig11, "ECKeyValue");
        var namedCurve = keyValue == null ? null : Child(keyValue, NsDsig11, "NamedCurve");
        if (keyValue == null || namedCurve == null)
            throw Fail("the ECDH-ES OriginatorKeyInfo has no dsig11:ECKeyValue with a NamedCurve");
        var curve = Attr(namedCurve, "URI");
        if (curve != "urn:oid:" + key.CurveOid)
            throw Fail("the ECDH-ES ephemeral key is on " + OrNone(curve) + ", not on this service provider's " + key.Kind);
        try
        {
            var point = B64(Child(keyValue, NsDsig11, "PublicKey"));
            var size = (point.Length - 1) / 2;
            if (point.Length < 3 || point[0] != 4 || point.Length != 1 + 2 * size) throw new CryptographicException("point");
            var mine = key.Ecdh!.ExportParameters(false);
            if (size != mine.Q.X!.Length) throw new CryptographicException("point size");
            using var ephemeral = ECDiffieHellman.Create(new ECParameters
            {
                Curve = mine.Curve,
                Q = new ECPoint { X = point[1..(1 + size)], Y = point[(1 + size)..] },
            });
            var z = key.Ecdh.DeriveRawSecretAgreement(ephemeral.PublicKey);
            var kek = ConcatKdfDerive(new HashAlgorithmName(digest), z, otherInfo.ToArray(), kekLength);
            CryptographicOperations.ZeroMemory(z);
            var wrapped = B64(Child(Child(encryptedKey, NsXenc, "CipherData"), NsXenc, "CipherValue"));
            var engine = new AesWrapEngine();
            engine.Init(false, new KeyParameter(kek));
            CryptographicOperations.ZeroMemory(kek);
            return engine.Unwrap(wrapped, 0, wrapped.Length);
        }
        catch (Exception ex) when (ex is not XmlError)
        {
            throw Fail(Uniform, ex);
        }
    }

    // XML Encryption 1.1 section 5.4.1: each ConcatKDFParams attribute is a hexBinary bit string
    // whose first octet counts the padding bits; OtherInfo is the concatenation of the bit strings.
    static byte[] BitString(string hex, string name)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromHexString(hex);
        }
        catch (FormatException ex)
        {
            throw Fail("the ConcatKDFParams " + name + " is not hexBinary", ex);
        }
        if (bytes.Length == 0 || bytes[0] != 0)
            throw Fail("the ConcatKDFParams " + name + " is not a whole-octet bit string");
        return bytes[1..];
    }

    /// <summary>NIST SP 800-56A ConcatKDF: Hash(counter || Z || OtherInfo), counter from 1.</summary>
    internal static byte[] ConcatKdfDerive(HashAlgorithmName hash, byte[] z, byte[] otherInfo, int length)
    {
        var output = new List<byte>();
        for (uint counter = 1; output.Count < length; counter++)
        {
            var input = new byte[4 + z.Length + otherInfo.Length];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(input, counter);
            z.CopyTo(input, 4);
            otherInfo.CopyTo(input, 4 + z.Length);
            output.AddRange(hash.Name switch
            {
                "SHA384" => SHA384.HashData(input),
                "SHA512" => SHA512.HashData(input),
                _ => SHA256.HashData(input),
            });
        }
        return output.Take(length).ToArray();
    }

    // ------------------------------------------------------------------ ML-KEM + HKDF

    static byte[] KemDerive(XmlElement encryptedKey, XmlDecryptionKey key, string contentAlg, int contentKeyLength)
    {
        var method = Child(encryptedKey, NsXenc, "EncryptionMethod")!;
        var derivation = Child(method, NsXenc11, "KeyDerivationMethod");
        if (derivation == null || Attr(derivation, "Algorithm") != Hkdf)
            throw Fail("the " + key.KemName + " key derivation " + OrNone(derivation == null ? "" : Attr(derivation, "Algorithm")) + " is not supported; HKDF is");
        var parameters = Child(derivation, NsDsigMore2021, "HKDFParams") ?? throw Fail("the HKDF has no HKDFParams");
        var prf = Child(parameters, NsDsigMore2021, "PRF");
        if (prf == null || !Prfs.TryGetValue(Attr(prf, "Algorithm"), out var hash))
            throw Fail("the HKDF PRF " + OrNone(prf == null ? "" : Attr(prf, "Algorithm")) + " is not supported (hmac-sha256, hmac-sha384, hmac-sha512)");
        var lengthElement = Child(parameters, NsDsigMore2021, "KeyLength");
        if (lengthElement == null || !int.TryParse(lengthElement.InnerText.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var length) || length != contentKeyLength)
            throw Fail("the HKDF KeyLength is not the " + contentKeyLength + " octets the content cipher needs");
        byte[] info, salt;
        try
        {
            var infoElement = Child(parameters, NsDsigMore2021, "Info");
            info = infoElement == null ? Array.Empty<byte>() : B64(infoElement);
            var saltElement = Child(parameters, NsDsigMore2021, "Salt");
            salt = saltElement == null ? Array.Empty<byte>() : B64(saltElement);
        }
        catch (FormatException ex)
        {
            throw Fail("the HKDFParams Info or Salt is not base64", ex);
        }
        var spec = XmlDecryptionKey.Kems.Values.First(kem => kem.Name == key.KemName);
        try
        {
            var ciphertext = B64(Child(Child(encryptedKey, NsXenc, "CipherData"), NsXenc, "CipherValue"));
            if (ciphertext.Length != spec.Ciphertext) throw new CryptographicException("ciphertext length");
            var decapsulator = new MLKemDecapsulator(spec.Parameters);
            decapsulator.Init(key.MlKem!);
            var secret = new byte[decapsulator.SecretLength];
            decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
            var contentKey = HKDF.DeriveKey(hash, secret, length, salt, info);
            CryptographicOperations.ZeroMemory(secret);
            return contentKey;
        }
        catch (Exception ex) when (ex is not XmlError)
        {
            throw Fail(Uniform, ex);
        }
    }

    // ------------------------------------------------------------------ content

    static byte[] Gcm(byte[] key, byte[] blob)
    {
        if (blob.Length < 12 + 16) throw new CryptographicException("short");
        var plain = new byte[blob.Length - 12 - 16];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(12, plain.Length), blob.AsSpan(blob.Length - 16), plain);
        return plain;
    }

    // XML Encryption section 5.2: the last octet counts the padding octets, and only it is defined;
    // the others may be anything (ISO 10126, as Santuario sends), so only it is read.
    static byte[] Cbc(byte[] key, byte[] blob)
    {
        if (blob.Length < 32 || blob.Length % 16 != 0) throw new CryptographicException("blocks");
        using var aes = Aes.Create();
        aes.Key = key;
        var plain = aes.DecryptCbc(blob.AsSpan(16), blob.AsSpan(0, 16), PaddingMode.None);
        var pad = plain[^1];
        if (pad < 1 || pad > 16) throw new CryptographicException("padding");
        return plain[..^pad];
    }

    // ------------------------------------------------------------------ helpers

    static bool Same(XmlNode node, string ns, string local) => node.NamespaceURI == ns && node.LocalName == local;

    static XmlElement? Child(XmlElement? parent, string ns, string local) =>
        parent?.ChildNodes.OfType<XmlElement>().FirstOrDefault(child => Same(child, ns, local));

    static List<XmlElement> Descendants(XmlElement parent, string ns, string local) =>
        parent.GetElementsByTagName(local, ns).OfType<XmlElement>().ToList();

    static string Attr(XmlElement element, string name) => element.GetAttribute(name);

    static byte[] B64(XmlElement? element)
    {
        if (element == null) throw new CryptographicException("missing value");
        return Convert.FromBase64String(string.Concat(element.InnerText.Where(ch => !char.IsWhiteSpace(ch))));
    }

    static string OrNone(string value) => value.Length == 0 ? "(none)" : value;

    static XmlError Fail(string message, Exception? cause = null) => new("decryption", message, cause);
}
