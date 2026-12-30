// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text.Json.Nodes;
using System.Xml;
using IyaSec.Saml;
using Xunit;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>The tests that change CryptoConfig, which is process-wide: they run alone.</summary>
[CollectionDefinition("process-wide CryptoConfig", DisableParallelization = true)]
public sealed class ProcessWideCryptoConfig
{
}

/// <summary>
/// CryptoConfig maps a name to one type for the whole process. A description that looks like the other
/// C# library's but comes from another assembly, one of another shape, any at all for an RSA method,
/// and another deformatter or digest for a name SignedXml looks up are all refused, and the library
/// says why.
/// </summary>
[Collection("process-wide CryptoConfig")]
public class SharedDescriptionTests
{
    const string Ecdsa = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    const string MlDsa = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";

    const string Rsa = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    [Fact]
    public void ALookAlikeOrAForeignImplementationIsRefused()
    {
        var vectors = new[] { "ecdsa-sha256", "ml-dsa-44", "rsa-sha256" }
            .Select(name => JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "xml", name + ".json")))!.AsObject())
            .ToList();
        var deformatter = typeof(RSAPKCS1SignatureDeformatter).AssemblyQualifiedName!;
        const string Sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
        foreach (var vector in vectors) Assert.NotNull(Verify(vector));
        try
        {
            // Same names and namespace as the other library's, from this test assembly: refused.
            CryptoConfig.AddAlgorithm(typeof(IyaSec.WsFed.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.WsFed.MlDsa44Description), MlDsa);
            foreach (var vector in vectors.Take(2)) Refused(vector);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.MlDsa44Description), MlDsa);
            // Another shape for an ECDSA URI: refused.
            CryptoConfig.AddAlgorithm(typeof(ForeignDescription), Ecdsa);
            Refused(vectors[0]);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.EcdsaSha256Description), Ecdsa);
            foreach (var vector in vectors) Assert.NotNull(Verify(vector));
            // A description from .NET's own assembly, for an RSA URI: refused.
            CryptoConfig.AddAlgorithm(typeof(SignatureDescription), Rsa);
            Refused(vectors[2]);
            Unregister(Rsa);
            // A deformatter that accepts everything, for the one .NET's RSA description asks for: refused.
            CryptoConfig.AddAlgorithm(typeof(AcceptAllDeformatter), deformatter);
            foreach (var vector in vectors) Refused(vector);
            Unregister(deformatter);
            // Another digest for a DigestMethod URI: refused.
            CryptoConfig.AddAlgorithm(typeof(OverrideDigest), Sha256);
            foreach (var vector in vectors) Refused(vector);
            Unregister(Sha256);
            // A .NET transform, but not the one for the name: inclusive C14N for #WithComments, XSLT for enveloped.
            CryptoConfig.AddAlgorithm(typeof(XmlDsigC14NTransform), SignedXml.XmlDsigC14NWithCommentsTransformUrl);
            foreach (var vector in vectors) Refused(vector);
            Unregister(SignedXml.XmlDsigC14NWithCommentsTransformUrl);
            CryptoConfig.AddAlgorithm(typeof(XmlDsigXsltTransform), SignedXml.XmlDsigEnvelopedSignatureTransformUrl);
            foreach (var vector in vectors) Refused(vector);
            Unregister(SignedXml.XmlDsigEnvelopedSignatureTransformUrl);
        }
        finally
        {
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.MlDsa44Description), MlDsa);
            Unregister(Rsa);
            Unregister(deformatter);
            Unregister(Sha256);
            Unregister(SignedXml.XmlDsigC14NWithCommentsTransformUrl);
            Unregister(SignedXml.XmlDsigEnvelopedSignatureTransformUrl);
        }
        foreach (var vector in vectors) Assert.NotNull(Verify(vector));
    }

    static void Refused(JsonObject vector)
    {
        var err = Assert.Throws<SamlException>(() => Verify(vector));
        Assert.Equal("signature", err.Code);
        Assert.Contains("another implementation is registered in this process (CryptoConfig)", err.Message);
    }

    /// <summary>
    /// CryptoConfig has no way to take a name back: the name is removed from CryptoConfig's private
    /// table of added (and cached) names, the one static ConcurrentDictionary of string to Type it has,
    /// so that the next lookup is .NET's own again.
    /// </summary>
    static void Unregister(string name)
    {
        var tables = typeof(CryptoConfig).GetFields(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
            .Where(field => field.FieldType == typeof(System.Collections.Concurrent.ConcurrentDictionary<string, Type>))
            .ToList();
        Assert.Single(tables);
        var table = (System.Collections.Concurrent.ConcurrentDictionary<string, Type>?)tables[0].GetValue(null);
        table?.TryRemove(name, out _);
    }

    /// <summary>A deformatter that accepts every signature.</summary>
    public sealed class AcceptAllDeformatter : AsymmetricSignatureDeformatter
    {
        public override void SetKey(AsymmetricAlgorithm key)
        {
        }

        public override void SetHashAlgorithm(string strName)
        {
        }

        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) => true;
    }

    /// <summary>A digest that is not .NET's SHA-256.</summary>
    public sealed class OverrideDigest : HashAlgorithm
    {
        public override void Initialize()
        {
        }

        protected override void HashCore(byte[] array, int ibStart, int cbSize)
        {
        }

        protected override byte[] HashFinal() => new byte[32];
    }

    /// <summary>Every name the library's checks resolve through CryptoConfig covers each digest and canonicalization it accepts.</summary>
    [Fact]
    public void EveryAcceptedDigestAndCanonicalizationIsChecked()
    {
        var checkedNames = XmlSignatureDescriptions.Dependencies.Select(dependency => dependency.Name).ToHashSet();
        foreach (var row in AlgorithmTable.Rows.Where(row => row.Kind == AlgorithmTable.XmlDigest || row.Kind == AlgorithmTable.XmlCanonicalization))
            Assert.Contains(row.Id, checkedNames);
    }

    /// <summary>A description of another shape for an ECDSA URI: what an unrelated library could register.</summary>
    public sealed class ForeignDescription : SignatureDescription
    {
        public ForeignDescription()
        {
            KeyAlgorithm = typeof(ECDsa).AssemblyQualifiedName;
            DigestAlgorithm = HashAlgorithmName.SHA256.Name;
        }

        public override HashAlgorithm CreateDigest() => SHA256.Create();
    }

    static string? Verify(JsonObject vector)
    {
        var root = XmlUtil.Parse((string)(vector["assertion_xml"] ?? vector["response_xml"])!, "the vector");
        var cert = Keys.LoadCertificate((string)vector["certificate_pem"]!);
        return Canon.VerifySigned(root, new[] { cert }, "the message");
    }
}
