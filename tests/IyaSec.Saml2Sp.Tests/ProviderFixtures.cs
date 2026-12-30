// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using IyaSec.Saml;
using Xunit;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>Fixtures and checks the provider tests share.</summary>
static class ProviderFixtures
{
    /// <summary>An RSA-SHA256 signature over a ds:Object with Id <paramref name="id"/>, inside the Signature.</summary>
    internal static string SignatureOverAnObject(RSA key, X509Certificate2 certificate, string id)
    {
        var holder = new XmlDocument { PreserveWhitespace = true };
        holder.LoadXml("<w:Holder xmlns:w=\"urn:test\"/>");
        var content = new XmlDocument { PreserveWhitespace = true };
        content.LoadXml("<w:Other xmlns:w=\"urn:test\">signed elsewhere</w:Other>");
        var signed = new SignedXml(holder) { SigningKey = key };
        signed.AddObject(new DataObject { Id = id, Data = content.ChildNodes });
        var reference = new Reference("#" + id) { DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256" };
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var info = new KeyInfo();
        info.AddClause(new KeyInfoX509Data(certificate));
        signed.KeyInfo = info;
        signed.ComputeSignature();
        return signed.GetXml().OuterXml;
    }

    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// The key rules hold in every JoseProviders entry point, not only in the callers above them:
    /// RS256 with an RSA key of 1024 bits neither verifies nor signs where 2048 bits does, an
    /// algorithm with no row signs nothing.
    /// </summary>
    internal static void KeyRulesHold()
    {
        foreach (var (bits, fits) in new[] { (1024, false), (2048, true) })
        {
            using var rsa = RSA.Create(bits);
            var key = rsa.ExportParameters(false);
            var members = new Dictionary<string, string> { ["kty"] = "RSA", ["n"] = B64(key.Modulus!), ["e"] = B64(key.Exponent!) };
            Func<string, string?> member = name => members.GetValueOrDefault(name);
            var input = B64(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\"}")) + "." + B64(Encoding.UTF8.GetBytes("{\"n\":1}"));
            var signature = rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            Assert.Equal(fits, JoseProviders.VerifyRaw("RS256", member, Encoding.ASCII.GetBytes(input), signature));
            Assert.Equal(fits, JoseProviders.VerifyCompact(input + "." + B64(signature), "RS256", new[] { member }) == 0);
            if (fits) Assert.NotNull(JoseProviders.SignStandard("RS256", rsa, new byte[] { 1 }));
            else Assert.Throws<ArgumentException>(() => JoseProviders.SignStandard("RS256", rsa, new byte[] { 1 }));
        }
        using (var anyKey = RSA.Create(2048))
            Assert.Null(JoseProviders.SignStandard("no-such-alg", anyKey, new byte[] { 1 }));
    }
}
