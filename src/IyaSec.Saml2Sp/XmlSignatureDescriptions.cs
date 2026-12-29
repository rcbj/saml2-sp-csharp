// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Security.Cryptography.Xml;

namespace IyaSec.Saml;

/// <summary>
/// The SignatureDescriptions for the XML Signature methods SignedXml does not implement: ECDSA
/// (RFC 9231, SignatureValue raw r || s, DER also read), and ML-DSA and SLH-DSA (pure, empty
/// context, the URIs of draft-eastlake-rfc9231bis-xmlsec-uris-11).
///
/// <para><b>CryptoConfig is process-wide.</b> <see cref="CryptoConfig.AddAlgorithm"/> maps a URI
/// to a type for every SignedXml in the process, this library's or anybody else's, and a later
/// registration of the same URI replaces an earlier one. So registering these turns ECDSA, ML-DSA
/// and SLH-DSA on for every SignedXml user in the process, and another library that registers its
/// own type for one of these URIs takes it over. Two rules follow.</para>
///
/// <para>One shape. This file is the same in saml2-sp-csharp and wsfed-caep-csharp (only the
/// namespace differs), and a description of either library works with the keys of both: an ECDSA
/// description takes any <see cref="ECDsa"/>, and an ML-DSA or SLH-DSA description takes any
/// <see cref="DSA"/>-derived key and reads only its <see cref="AsymmetricAlgorithm.ExportSubjectPublicKeyInfo"/>,
/// which <see cref="XmlPqKey"/> answers with the certificate's subjectPublicKeyInfo (a real DSA key
/// names DSA there, and does not verify). So with both libraries in one process, whichever registered
/// last, both verify.</para>
///
/// <para>Checked before use. <see cref="Usable"/> asks CryptoConfig what SignedXml will be given for
/// a URI. For a Standard (RSA) method it must be nothing (CryptoConfig holds no RSA description of
/// its own; SignedXml then takes .NET's from the Xml assembly), and for an Iya method it must be this
/// file's type, or the same type of the other library: same name and namespace, from an assembly
/// whose simple name is IyaSec.Saml2Sp or IyaSec.WsFedCaep. Neither assembly is strong-named, so that
/// is a check by name: it catches a registration made by accident, and is not a boundary against code
/// already running in the process. <see cref="Usable"/> also asks for every other name SignedXml or
/// .NET's RSA description looks up through CryptoConfig for what this library accepts
/// (<see cref="Dependencies"/>: the RSA deformatter, the digests, the canonicalizations and the
/// enveloped-signature transform), and each must be nothing or .NET's own. The callers refuse a
/// signature, with a message that says so, when anything else is registered.</para>
///
/// <para>What the check cannot close. SignedXml looks the description and every other name up again
/// inside CheckSignature, so code in the same process that registers another type between <see cref="Usable"/>
/// and those lookups is not seen (a time-of-check to time-of-use gap). It cannot be closed while SignedXml
/// picks the description; code that can call <see cref="CryptoConfig.AddAlgorithm"/> in the process can
/// do as much harm in other ways.</para>
///
/// <para><see cref="Register"/> replaces, without saying so, any description the application registered
/// earlier for one of these URIs (an ECDSA SignatureDescription of its own, say): CryptoConfig keeps the
/// last registration. An application that needs its own must register it after this library's first
/// use, and this library then refuses those signatures.</para>
/// </summary>
internal static class XmlSignatureDescriptions
{
    const string More2001 = "http://www.w3.org/2001/04/xmldsig-more#";
    const string More2026 = "http://www.w3.org/2026/08/xmldsig-more#";

    /// <summary>The namespaces of the libraries that carry this file.</summary>
    static readonly string[] SharedNamespaces = { "IyaSec.Saml", "IyaSec.WsFed" };

    /// <summary>The simple names of the assemblies of the libraries that carry this file.</summary>
    static readonly string[] SharedAssemblies = { "IyaSec.Saml2Sp", "IyaSec.WsFedCaep" };

    static bool Framework<T>(object made, Type assemblyOf) => made is T && made.GetType().Assembly == assemblyOf.Assembly;

    /// <summary>
    /// The other names SignedXml, or .NET's RSA SignatureDescription, resolves through CryptoConfig for
    /// a signature this library accepts, and what each may resolve to (null always may: SignedXml then
    /// uses its own). .NET's RSA description makes its deformatter with
    /// <c>CryptoConfig.CreateFromName(DeformatterAlgorithm)</c>, and a Reference's DigestMethod and every
    /// Transform and CanonicalizationMethod go through CryptoConfig first too.
    /// </summary>
    internal static readonly IReadOnlyList<(string Name, Func<object, bool> Allowed)> Dependencies = new (string, Func<object, bool>)[]
    {
        (typeof(RSAPKCS1SignatureDeformatter).AssemblyQualifiedName!, made => made.GetType() == typeof(RSAPKCS1SignatureDeformatter)),
        ("SHA256", made => Framework<SHA256>(made, typeof(SHA256))),
        ("SHA384", made => Framework<SHA384>(made, typeof(SHA384))),
        ("SHA512", made => Framework<SHA512>(made, typeof(SHA512))),
        ("http://www.w3.org/2001/04/xmlenc#sha256", made => Framework<SHA256>(made, typeof(SHA256))),
        (More2001 + "sha384", made => Framework<SHA384>(made, typeof(SHA384))),
        ("http://www.w3.org/2001/04/xmlenc#sha512", made => Framework<SHA512>(made, typeof(SHA512))),
        (SignedXml.XmlDsigExcC14NTransformUrl, made => Framework<Transform>(made, typeof(SignedXml))),
        (SignedXml.XmlDsigExcC14NWithCommentsTransformUrl, made => Framework<Transform>(made, typeof(SignedXml))),
        (SignedXml.XmlDsigC14NTransformUrl, made => Framework<Transform>(made, typeof(SignedXml))),
        (SignedXml.XmlDsigC14NWithCommentsTransformUrl, made => Framework<Transform>(made, typeof(SignedXml))),
        (SignedXml.XmlDsigEnvelopedSignatureTransformUrl, made => Framework<Transform>(made, typeof(SignedXml))),
    };

    /// <summary>True when every one of <see cref="Dependencies"/> resolves to nothing or to .NET's own.</summary>
    static bool DependenciesUntouched()
    {
        foreach (var (name, allowed) in Dependencies)
        {
            object? made;
            try
            {
                made = CryptoConfig.CreateFromName(name);
            }
            catch (Exception)
            {
                return false;
            }
            try
            {
                if (made != null && !allowed(made)) return false;
            }
            finally
            {
                (made as IDisposable)?.Dispose();
            }
        }
        return true;
    }

    /// <summary>The description of every method this file covers, by URI.</summary>
    public static readonly IReadOnlyDictionary<string, Type> ByUri = new Dictionary<string, Type>(StringComparer.Ordinal)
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

    static readonly object Gate = new();
    static bool registered;

    /// <summary>
    /// Registers the descriptions for <paramref name="uris"/> with CryptoConfig, once: a second
    /// caller waits on the lock until the first has registered, and then does nothing.
    /// </summary>
    public static void Register(IEnumerable<string> uris)
    {
        lock (Gate)
        {
            if (registered) return;
            foreach (var uri in uris) CryptoConfig.AddAlgorithm(ByUri[uri], uri);
            registered = true;
        }
    }

    /// <summary>
    /// True when the description SignedXml will be given for <paramref name="uri"/> is one this
    /// library can rely on: .NET's own for a Standard method (<paramref name="standard"/>), or one of
    /// this file's shape (this library's or the other's) for an Iya method.
    /// </summary>
    public static bool Usable(string uri, bool standard)
    {
        if (!DependenciesUntouched()) return false;
        object? made;
        try
        {
            made = CryptoConfig.CreateFromName(uri);
        }
        catch (Exception)
        {
            return false;
        }
        // CryptoConfig holds no RSA SignatureDescription; SignedXml takes .NET's own when it answers null.
        if (standard) return made == null;
        if (made is not SignatureDescription description || !ByUri.TryGetValue(uri, out var ours)) return false;
        var type = description.GetType();
        if (type == ours) return true;
        var expected = (SignatureDescription)Activator.CreateInstance(ours)!;
        return type.Name == ours.Name && SharedNamespaces.Contains(type.Namespace) &&
            SharedAssemblies.Contains(type.Assembly.GetName().Name) &&
            description.KeyAlgorithm == expected.KeyAlgorithm && description.DigestAlgorithm == expected.DigestAlgorithm;
    }
}

/// <summary>
/// The key SignedXml hands an ML-DSA or SLH-DSA description: a certificate's subjectPublicKeyInfo
/// (to verify), or a signing function (to sign). It derives from <see cref="DSA"/> only so that
/// SignedXml's key-type check accepts it for a description whose KeyAlgorithm is DSA; it does no DSA.
/// </summary>
internal sealed class XmlPqKey : DSA
{
    readonly byte[]? spki;
    readonly Func<byte[], byte[]>? sign;

    /// <summary>A verification key: the certificate's DER subjectPublicKeyInfo.</summary>
    public XmlPqKey(byte[] subjectPublicKeyInfo) => spki = subjectPublicKeyInfo;

    /// <summary>A signing key: <paramref name="sign"/> signs the message (the canonical SignedInfo).</summary>
    public XmlPqKey(Func<byte[], byte[]> sign) => this.sign = sign;

    internal byte[] Sign(byte[] message) => (sign ?? throw new CryptographicException("not a signing key"))(message);

    public override byte[] ExportSubjectPublicKeyInfo() => spki ?? throw new CryptographicException("not a verification key");

    public override byte[] CreateSignature(byte[] rgbHash) => throw new CryptographicException("not a DSA key");

    public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) => false;

    public override DSAParameters ExportParameters(bool includePrivateParameters) => throw new CryptographicException("not a DSA key");

    public override void ImportParameters(DSAParameters parameters) => throw new CryptographicException("not a DSA key");
}

/// <summary>ECDSA: KeyAlgorithm <see cref="ECDsa"/>, the method's hash.</summary>
public abstract class EcdsaDescription : SignatureDescription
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

/// <summary>
/// ML-DSA or SLH-DSA, pure: KeyAlgorithm <see cref="DSA"/> (see <see cref="XmlPqKey"/>), and a
/// "digest" that is the canonical SignedInfo octets themselves, so the signature is over the
/// message as FIPS 204 and 205 define it.
/// </summary>
public abstract class PureDescription : SignatureDescription
{
    readonly string uri;

    protected PureDescription(string uri)
    {
        this.uri = uri;
        KeyAlgorithm = typeof(DSA).AssemblyQualifiedName;
        DigestAlgorithm = "message";
    }

    public override HashAlgorithm CreateDigest() => new MessageHash();

    public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key) => new PureDeformatter(key, uri);

    public override AsymmetricSignatureFormatter CreateFormatter(AsymmetricAlgorithm key) => new PureFormatter(key);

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

    sealed class PureDeformatter : AsymmetricSignatureDeformatter
    {
        AsymmetricAlgorithm key;
        readonly string uri;

        internal PureDeformatter(AsymmetricAlgorithm key, string uri)
        {
            this.key = key;
            this.uri = uri;
        }

        public override void SetKey(AsymmetricAlgorithm key) => this.key = key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        /// <summary><paramref name="rgbHash"/> is the canonical SignedInfo itself.</summary>
        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature)
        {
            try
            {
                return SignatureAlgorithms.VerifyXmlSpki(uri, key.ExportSubjectPublicKeyInfo(), rgbHash, rgbSignature);
            }
            catch (Exception)
            {
                return false;
            }
        }
    }

    sealed class PureFormatter : AsymmetricSignatureFormatter
    {
        AsymmetricAlgorithm key;

        internal PureFormatter(AsymmetricAlgorithm key) => this.key = key;

        public override void SetKey(AsymmetricAlgorithm key) => this.key = key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        public override byte[] CreateSignature(byte[] rgbHash) =>
            (key as XmlPqKey ?? throw new CryptographicException("not a signing key of this library")).Sign(rgbHash);
    }
}

public sealed class MlDsa44Description : PureDescription
{
    public MlDsa44Description() : base("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44") { }
}

public sealed class MlDsa65Description : PureDescription
{
    public MlDsa65Description() : base("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65") { }
}

public sealed class MlDsa87Description : PureDescription
{
    public MlDsa87Description() : base("http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87") { }
}

public sealed class SlhDsaSha2Description : PureDescription
{
    public SlhDsaSha2Description() : base("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s") { }
}

public sealed class SlhDsaShakeDescription : PureDescription
{
    public SlhDsaShakeDescription() : base("http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s") { }
}
