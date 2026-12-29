// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace IyaSec.Saml;

/// <summary>
/// The XML Signature providers. Every XML signature is checked by
/// <see cref="SignedXml"/> (System.Security.Cryptography.Xml): it resolves the Reference, runs its
/// Transforms, canonicalizes, digests and checks the SignatureValue. RSA PKCS #1 v1.5 with SHA-256,
/// SHA-384 and SHA-512 is SignedXml's own (the <see cref="CryptoProvider.Standard"/> rows of
/// <see cref="AlgorithmTable"/>). SignedXml has no ECDSA, ML-DSA or SLH-DSA, so those methods (the
/// <see cref="CryptoProvider.Iya"/> rows) are <see cref="SignatureDescription"/>s of this library
/// over its own code (<see cref="SignatureAlgorithms.VerifyXml"/>, <see cref="JwsSigningKey"/>),
/// registered once with <see cref="CryptoConfig"/>, which SignedXml asks before its own list.
/// Moving one to the standard library is one row of the table and deleting its registration.
///
/// The anti-wrapping rules stay in the caller (exactly one Reference, to the element being
/// consumed), and <see cref="StrictSignedXml"/> resolves that Reference to that element and to
/// nothing else, and only when exactly one element of the document carries the ID under any of the
/// names SignedXml looks for (<c>Id</c>, <c>id</c>, <c>ID</c>).
/// wsfed-caep-csharp does the same with its public SamlSignedXml and SignedInfoDescription.
/// </summary>
public static class XmlSignatureProviders
{
    const string More2001 = "http://www.w3.org/2001/04/xmldsig-more#";
    const string More2026 = "http://www.w3.org/2026/08/xmldsig-more#";

    /// <summary>The SignatureDescription of every Iya SignatureMethod, by URI.</summary>
    static readonly Dictionary<string, Type> Descriptions = new(StringComparer.Ordinal)
    {
        [More2001 + "ecdsa-sha256"] = typeof(EcdsaSha256Description),
        [More2001 + "ecdsa-sha384"] = typeof(EcdsaSha384Description),
        [More2001 + "ecdsa-sha512"] = typeof(EcdsaSha512Description),
        [More2026 + "ml-dsa-44"] = typeof(MlDsa44Description),
        [More2026 + "ml-dsa-65"] = typeof(MlDsa65Description),
        [More2026 + "ml-dsa-87"] = typeof(MlDsa87Description),
        [More2026 + "slh-dsa-sha2-128s"] = typeof(SlhDsaSha2Description),
        [More2026 + "slh-dsa-shake-128s"] = typeof(SlhDsaShakeDescription),
    };

    /// <summary>
    /// CryptoConfig is process-wide: it is written once, here, when this class is first used (the
    /// runtime runs a static constructor exactly once, whatever the number of threads), and never
    /// again, so concurrent verifications only read it.
    /// </summary>
    static XmlSignatureProviders()
    {
        foreach (var pair in Descriptions)
        {
            if (AlgorithmTable.Of(AlgorithmTable.XmlSignature, pair.Key) == CryptoProvider.Iya)
                CryptoConfig.AddAlgorithm(pair.Value, pair.Key);
        }
    }

    /// <summary>The URIs a SignatureDescription of this library is registered for.</summary>
    internal static IReadOnlyCollection<string> Registered => Descriptions.Keys;

    /// <summary>
    /// True when the <paramref name="signature"/> element (a child of <paramref name="target"/>,
    /// whose ID is <paramref name="id"/>) verifies with SignedXml against the public key of
    /// <paramref name="certificate"/>, the key being the kind <paramref name="methodUri"/> names: RSA
    /// of <see cref="SignatureAlgorithms.MinRsaBits"/> bits or more, EC of 256 bits or more, or that
    /// ML-DSA or SLH-DSA parameter set. The Reference is resolved to <paramref name="target"/> only.
    /// Never throws.
    /// </summary>
    public static bool Verify(XmlElement signature, XmlElement target, string id, string methodUri, X509Certificate2 certificate)
    {
        var method = SignatureAlgorithms.XmlMethodOf(methodUri);
        if (method == null) return false;
        AsymmetricAlgorithm? key = null;
        try
        {
            switch (method.Kind)
            {
                case "RSA":
                    var rsa = certificate.GetRSAPublicKey();
                    key = rsa;
                    if (rsa == null || rsa.KeySize < SignatureAlgorithms.MinRsaBits) return false;
                    break;
                case "ECDSA":
                    var ec = certificate.GetECDsaPublicKey();
                    key = ec;
                    if (ec == null || ec.KeySize < 256) return false;
                    break;
                default:
                    key = new IyaXmlKey(certificate, methodUri);
                    break;
            }
            var signed = new StrictSignedXml(target, id);
            signed.LoadXml(signature);
            return signed.CheckSignature(key) && signed.Resolved;
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            key?.Dispose();
        }
    }

    /// <summary>
    /// The SignatureValue over the canonical SignedInfo octets, made by the SignatureDescription
    /// SignedXml would use to check it: SignedXml's own RSA formatter (PKCS #1 v1.5 over the
    /// method's hash), or this library's for ECDSA (raw r || s), ML-DSA and SLH-DSA.
    /// </summary>
    public static byte[] SignValue(string methodUri, HashAlgorithmName hash, JwsSigningKey key, string? jwsAlg, byte[] canonicalSignedInfo)
    {
        if (AlgorithmTable.Of(AlgorithmTable.XmlSignature, methodUri) == CryptoProvider.Standard)
        {
            var formatter = new RSAPKCS1SignatureFormatter(key.Rsa ?? throw new CryptographicException("not an RSA key"));
            formatter.SetHashAlgorithm(hash.Name!);
            return formatter.CreateSignature(Digest(hash, canonicalSignedInfo));
        }
        var description = (IyaDescription)Activator.CreateInstance(Descriptions[methodUri])!;
        AsymmetricAlgorithm signer = description is EcdsaDescription ? key.Ec ?? throw new CryptographicException("not an EC key") : new IyaXmlKey(key, jwsAlg!);
        using var digest = description.CreateDigest()!;
        digest.TransformFinalBlock(canonicalSignedInfo, 0, canonicalSignedInfo.Length);
        return description.CreateFormatter(signer).CreateSignature(digest);
    }

    static byte[] Digest(HashAlgorithmName hash, byte[] data) => hash.Name switch
    {
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        _ => SHA256.HashData(data),
    };

    /// <summary>
    /// SignedXml whose Reference resolves to the element being consumed and to nothing else: a
    /// wrapped copy elsewhere in the document, an element whose <c>Id</c> or <c>id</c> shadows the
    /// <c>ID</c>, or a second element with the same ID resolves to nothing, and the signature fails.
    /// </summary>
    sealed class StrictSignedXml : SignedXml
    {
        readonly XmlElement target;
        readonly string id;

        internal bool Resolved { get; private set; }

        internal StrictSignedXml(XmlElement target, string id) : base(target.OwnerDocument!)
        {
            this.target = target;
            this.id = id;
        }

        public override XmlElement? GetIdElement(XmlDocument? document, string idValue)
        {
            if (document == null || !ReferenceEquals(document, target.OwnerDocument) || idValue != id) return null;
            var carriers = 0;
            foreach (XmlNode node in document.GetElementsByTagName("*"))
            {
                if (node is not XmlElement element) continue;
                foreach (var name in new[] { "ID", "Id", "id" })
                    if (element.GetAttribute(name) == id && element.HasAttribute(name)) carriers++;
            }
            if (carriers != 1) return null;
            Resolved = true;
            return target;
        }
    }

    /// <summary>
    /// The public key of a certificate (to verify) or a <see cref="JwsSigningKey"/> (to sign) for an
    /// ML-DSA or SLH-DSA SignatureMethod, as SignedXml needs an AsymmetricAlgorithm.
    /// </summary>
    sealed class IyaXmlKey : AsymmetricAlgorithm
    {
        internal X509Certificate2? Certificate { get; }
        internal string? MethodUri { get; }
        internal JwsSigningKey? Signer { get; }
        internal string? JwsAlg { get; }

        internal IyaXmlKey(X509Certificate2 certificate, string methodUri)
        {
            Certificate = certificate;
            MethodUri = methodUri;
        }

        internal IyaXmlKey(JwsSigningKey signer, string jwsAlg)
        {
            Signer = signer;
            JwsAlg = jwsAlg;
        }
    }

    /// <summary>
    /// The "digest" of a pure signature (ML-DSA, SLH-DSA): the canonical SignedInfo octets
    /// themselves, so the signature is over the message as FIPS 204 and 205 define it.
    /// </summary>
    sealed class MessageHash : HashAlgorithm
    {
        MemoryStream buffer = new();

        public override void Initialize() => buffer = new MemoryStream();

        protected override void HashCore(byte[] array, int ibStart, int cbSize) => buffer.Write(array, ibStart, cbSize);

        protected override byte[] HashFinal()
        {
            var message = buffer.ToArray();
            buffer = new MemoryStream();
            return message;
        }
    }

    /// <summary>
    /// A SignatureDescription of this library for an Iya SignatureMethod. Public only because
    /// CryptoConfig registers public types; SignedXml creates them, nothing else should.
    /// </summary>
    public abstract class IyaDescription : SignatureDescription
    {
    }

    /// <summary>ECDSA (RFC 9231), the SignatureValue raw r || s (XML Signature 1.1); DER is also read.</summary>
    public abstract class EcdsaDescription : IyaDescription
    {
        readonly HashAlgorithmName hash;

        protected EcdsaDescription(HashAlgorithmName hash)
        {
            this.hash = hash;
            KeyAlgorithm = typeof(ECDsa).AssemblyQualifiedName;
            DigestAlgorithm = hash.Name;
        }

        public override HashAlgorithm CreateDigest() => hash.Name switch
        {
            "SHA384" => SHA384.Create(),
            "SHA512" => SHA512.Create(),
            _ => SHA256.Create(),
        };

        public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key) => new EcdsaDeformatter((ECDsa)key);

        public override AsymmetricSignatureFormatter CreateFormatter(AsymmetricAlgorithm key) => new EcdsaFormatter((ECDsa)key);
    }

    public sealed class EcdsaSha256Description : EcdsaDescription
    {
        public EcdsaSha256Description() : base(HashAlgorithmName.SHA256) { }
    }

    public sealed class EcdsaSha384Description : EcdsaDescription
    {
        public EcdsaSha384Description() : base(HashAlgorithmName.SHA384) { }
    }

    public sealed class EcdsaSha512Description : EcdsaDescription
    {
        public EcdsaSha512Description() : base(HashAlgorithmName.SHA512) { }
    }

    sealed class EcdsaDeformatter : AsymmetricSignatureDeformatter
    {
        ECDsa key;

        internal EcdsaDeformatter(ECDsa key) => this.key = key;

        public override void SetKey(AsymmetricAlgorithm key) => this.key = (ECDsa)key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature)
        {
            try
            {
                var field = (key.KeySize + 7) / 8;
                if (rgbSignature.Length == 2 * field)
                    return key.VerifyHash(rgbHash, rgbSignature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                return key.VerifyHash(rgbHash, rgbSignature, DSASignatureFormat.Rfc3279DerSequence);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }
    }

    sealed class EcdsaFormatter : AsymmetricSignatureFormatter
    {
        ECDsa key;

        internal EcdsaFormatter(ECDsa key) => this.key = key;

        public override void SetKey(AsymmetricAlgorithm key) => this.key = (ECDsa)key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        public override byte[] CreateSignature(byte[] rgbHash) => key.SignHash(rgbHash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <summary>ML-DSA or SLH-DSA, pure, empty context, by the URIs of draft-eastlake-rfc9231bis-xmlsec-uris-11.</summary>
    public abstract class PureDescription : IyaDescription
    {
        readonly string uri;

        protected PureDescription(string uri)
        {
            this.uri = uri;
            KeyAlgorithm = typeof(IyaXmlKey).AssemblyQualifiedName;
        }

        public override HashAlgorithm CreateDigest() => new MessageHash();

        public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key) => new PureDeformatter((IyaXmlKey)key, uri);

        public override AsymmetricSignatureFormatter CreateFormatter(AsymmetricAlgorithm key) => new PureFormatter((IyaXmlKey)key);
    }

    public sealed class MlDsa44Description : PureDescription
    {
        public MlDsa44Description() : base(More2026 + "ml-dsa-44") { }
    }

    public sealed class MlDsa65Description : PureDescription
    {
        public MlDsa65Description() : base(More2026 + "ml-dsa-65") { }
    }

    public sealed class MlDsa87Description : PureDescription
    {
        public MlDsa87Description() : base(More2026 + "ml-dsa-87") { }
    }

    public sealed class SlhDsaSha2Description : PureDescription
    {
        public SlhDsaSha2Description() : base(More2026 + "slh-dsa-sha2-128s") { }
    }

    public sealed class SlhDsaShakeDescription : PureDescription
    {
        public SlhDsaShakeDescription() : base(More2026 + "slh-dsa-shake-128s") { }
    }

    sealed class PureDeformatter : AsymmetricSignatureDeformatter
    {
        IyaXmlKey key;
        readonly string uri;

        internal PureDeformatter(IyaXmlKey key, string uri)
        {
            this.key = key;
            this.uri = uri;
        }

        public override void SetKey(AsymmetricAlgorithm key) => this.key = (IyaXmlKey)key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        /// <summary><paramref name="rgbHash"/> is the canonical SignedInfo itself (<see cref="MessageHash"/>).</summary>
        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) =>
            key.Certificate != null && key.MethodUri == uri && SignatureAlgorithms.VerifyXml(uri, key.Certificate, rgbHash, rgbSignature);
    }

    sealed class PureFormatter : AsymmetricSignatureFormatter
    {
        IyaXmlKey key;

        internal PureFormatter(IyaXmlKey key) => this.key = key;

        public override void SetKey(AsymmetricAlgorithm key) => this.key = (IyaXmlKey)key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        public override byte[] CreateSignature(byte[] rgbHash) =>
            (key.Signer ?? throw new CryptographicException("no signing key")).Sign(key.JwsAlg!, rgbHash);
    }
}
