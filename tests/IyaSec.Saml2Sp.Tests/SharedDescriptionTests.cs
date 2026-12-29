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
/// CryptoConfig maps a SignatureMethod URI to one type for the whole process. With the other C#
/// library's descriptions registered last, this library still verifies (the shape is shared);
/// with a foreign description registered, it refuses the signature and says why.
/// </summary>
[Collection("process-wide CryptoConfig")]
public class SharedDescriptionTests
{
    const string Ecdsa = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    const string MlDsa = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";

    [Fact]
    public void TheOtherLibrarysDescriptionsVerifyAndAForeignOneIsRefused()
    {
        var vectors = new[] { "ecdsa-sha256", "ml-dsa-44" }
            .Select(name => JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "xml", name + ".json")))!.AsObject())
            .ToList();
        foreach (var vector in vectors) Assert.NotNull(Verify(vector));
        try
        {
            CryptoConfig.AddAlgorithm(typeof(IyaSec.WsFed.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.WsFed.MlDsa44Description), MlDsa);
            foreach (var vector in vectors) Assert.NotNull(Verify(vector));
            CryptoConfig.AddAlgorithm(typeof(ForeignDescription), Ecdsa);
            World.Rejects(() => Verify(vectors[0]), "signature", "another SignatureDescription is registered");
        }
        finally
        {
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.EcdsaSha256Description), Ecdsa);
            CryptoConfig.AddAlgorithm(typeof(IyaSec.Saml.MlDsa44Description), MlDsa);
        }
        foreach (var vector in vectors) Assert.NotNull(Verify(vector));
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
