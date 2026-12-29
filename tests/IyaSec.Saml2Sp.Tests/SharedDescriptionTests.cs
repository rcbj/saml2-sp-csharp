// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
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
/// CryptoConfig maps a SignatureMethod URI to one type for the whole process. A description that
/// looks like the other C# library's but comes from another assembly, one of another shape, or any
/// at all for an RSA method is refused, and the library says why.
/// </summary>
[Collection("process-wide CryptoConfig")]
public class SharedDescriptionTests
{
    const string Ecdsa = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    const string MlDsa = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";

    const string Rsa = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    [Fact]
    public void ALookAlikeOrAForeignDescriptionIsRefused()
    {
        var vectors = new[] { "ecdsa-sha256", "ml-dsa-44", "rsa-sha256" }
            .Select(name => JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "xml", name + ".json")))!.AsObject())
            .ToList();
        foreach (var vector in vectors) Assert.NotNull(Verify(vector));
        try
        {
            // Same names and namespace as the other library's, from this test assembly: refused.
            CryptoConfig.AddAlgorithm(typeof(IyaSec.WsFed.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.WsFed.MlDsa44Description), MlDsa);
            foreach (var vector in vectors.Take(2)) World.Rejects(() => Verify(vector), "signature", "another SignatureDescription is registered");
            // Another shape for an ECDSA URI, and anything at all for an RSA one: refused.
            CryptoConfig.AddAlgorithm(typeof(ForeignDescription), Ecdsa, Rsa);
            foreach (var vector in new[] { vectors[0], vectors[2] }) World.Rejects(() => Verify(vector), "signature", "another SignatureDescription is registered");
        }
        finally
        {
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.MlDsa44Description), MlDsa);
            Unregister(Rsa);
        }
        foreach (var vector in vectors) Assert.NotNull(Verify(vector));
    }

    /// <summary>
    /// CryptoConfig has no way to take a name back, and SignedXml must find nothing for an RSA URI
    /// again after this test: the name is removed from CryptoConfig's private table of added names,
    /// the one static ConcurrentDictionary of string to Type it has.
    /// </summary>
    static void Unregister(string name)
    {
        var tables = typeof(CryptoConfig).GetFields(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
            .Where(field => field.FieldType == typeof(System.Collections.Concurrent.ConcurrentDictionary<string, Type>))
            .ToList();
        Assert.Single(tables);
        var table = (System.Collections.Concurrent.ConcurrentDictionary<string, Type>?)tables[0].GetValue(null);
        table?.TryRemove(name, out _);
        Assert.Null(CryptoConfig.CreateFromName(name));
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
