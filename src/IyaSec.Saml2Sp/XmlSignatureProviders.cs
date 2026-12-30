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
/// <see cref="CryptoProvider.Iya"/> rows) are the <see cref="SignatureDescription"/>s of
/// <see cref="XmlSignatureDescriptions"/>, registered once with <see cref="CryptoConfig"/>. SignedXml
/// finds a SignatureMethod's description through <see cref="CryptoConfig.CreateFromName(string)"/>
/// (the names added with AddAlgorithm, then CryptoConfig's built-in table, which holds no XML
/// SignatureDescription), and only when that finds nothing through its own list of known names
/// (CryptoHelpers.CreateFromKnownName, in the Xml assembly), which is where the RSA descriptions
/// come from. So for an RSA method CryptoConfig answers null unless someone registered one; registration is
/// process-wide (see <see cref="XmlSignatureDescriptions"/>), so before every check
/// <see cref="Usable"/> confirms that the description SignedXml will get is one this library relies on.
/// Moving a method to the standard library is one row of the table.
///
/// The anti-wrapping rules stay in the caller (exactly one Reference, to the element being
/// consumed), and <see cref="StrictSignedXml"/> resolves that Reference to that element and to
/// nothing else, and only when exactly one element of the document carries the ID under any of the
/// names SignedXml looks for (<c>Id</c>, <c>id</c>, <c>ID</c>).
/// wsfed-caep-csharp does the same, with the same <see cref="XmlSignatureDescriptions"/>.
/// </summary>
internal static class XmlSignatureProviders
{
    /// <summary>The Iya SignatureMethods: the ones registered with CryptoConfig.</summary>
    static readonly string[] IyaMethods = XmlSignatureDescriptions.ByUri.Keys
        .Where(uri => AlgorithmTable.Of(AlgorithmTable.XmlSignature, uri) == CryptoProvider.Iya).ToArray();

    /// <summary>
    /// CryptoConfig is process-wide: this library writes it once, when this class is first used
    /// (<see cref="XmlSignatureDescriptions.Register"/> holds a lock), and only reads it afterwards.
    /// </summary>
    static XmlSignatureProviders() => XmlSignatureDescriptions.Register(IyaMethods);

    /// <summary>The URIs a SignatureDescription of this library is registered for.</summary>
    internal static IReadOnlyCollection<string> Registered => IyaMethods;

    /// <summary>
    /// True when SignedXml will check <paramref name="methodUri"/> with a description this library
    /// relies on: .NET's own for a Standard method, the shared shape for an Iya one. False when
    /// something else in the process has registered another type for that URI.
    /// </summary>
    internal static bool Usable(string methodUri) =>
        XmlSignatureDescriptions.Usable(methodUri, AlgorithmTable.Of(AlgorithmTable.XmlSignature, methodUri) == CryptoProvider.Standard);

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
                    key = new XmlPqKey(certificate.PublicKey.ExportSubjectPublicKeyInfo());
                    break;
            }
            if (!Usable(methodUri)) return false;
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
        var description = (SignatureDescription)Activator.CreateInstance(XmlSignatureDescriptions.ByUri[methodUri])!;
        AsymmetricAlgorithm signer = description is EcdsaDescription
            ? key.Ec ?? throw new CryptographicException("not an EC key")
            : new XmlPqKey(message => key.Sign(jwsAlg!, message));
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
}
