// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml;
using IyaSec.Saml;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// What the service provider signs (AuthnRequest on HTTP-POST and HTTP-Redirect, ArtifactResolve)
/// with every method in <see cref="XmlSigning.Offered"/>, checked by a verifier written apart from
/// the library (and by the library's own where it verifies the method); the key and metadata rules;
/// and encrypted assertions to RSA, EC and ML-KEM keys through <c>Acs</c>. With OUTBOUND_ARTIFACTS
/// set to a directory, each signed message is also written there for the iya-sts outbound harness.
/// </summary>
public class SamlOutboundTests
{
    public static IEnumerable<object[]> Methods() => XmlSigning.Offered.Select(method => new object[] { method.Name });

    static readonly Dictionary<string, string> KeyFor = new()
    {
        ["rsa-sha256"] = "RS256", ["rsa-sha384"] = "RS256", ["rsa-sha512"] = "RS256",
        ["ecdsa-sha256"] = "ES256", ["ecdsa-sha384"] = "ES384", ["ecdsa-sha512"] = "ES512",
        ["ml-dsa-44"] = "ML-DSA-44", ["ml-dsa-65"] = "ML-DSA-65", ["ml-dsa-87"] = "ML-DSA-87",
        ["slh-dsa-sha2-128s"] = "SLH-DSA-SHA2-128s", ["slh-dsa-shake-128s"] = "SLH-DSA-SHAKE-128s",
    };

    static readonly Dictionary<string, (JwsSigningKey Key, X509Certificate2 Cert)> Made = new();

    internal static (JwsSigningKey Key, X509Certificate2 Cert) Pair(string jwsAlg)
    {
        lock (Made)
        {
            if (!Made.TryGetValue(jwsAlg, out var pair))
            {
                var key = JwsSigningKey.Generate(jwsAlg);
                pair = (key, XmlSigning.SelfSigned(key, Keys.ServiceProviderSubject("outbound test SP", World.SpEntity), 30));
                Made[jwsAlg] = pair;
            }
            return pair;
        }
    }

    static Dictionary<string, object?> Config((JwsSigningKey Key, X509Certificate2 Cert) pair, string? method, Dictionary<string, object?>? extra = null, string ars = "")
    {
        var config = World.TestConfig(null, ars);
        config["privateKey"] = pair.Key.ExportPkcs8Pem();
        config["certificate"] = pair.Cert.ExportCertificatePem();
        if (method != null) config["signatureAlgorithm"] = method;
        if (extra != null)
            foreach (var item in extra) config[item.Key] = item.Value;
        return config;
    }

    [Theory]
    [MemberData(nameof(Methods))]
    public void EveryOfferedMethodSignsAuthnRequestsAndArtifactResolve(string name)
    {
        var method = XmlSigning.Find(name)!;
        var pair = Pair(KeyFor[name]);
        var pem = pair.Cert.ExportCertificatePem();

        var post = ServiceProvider.Create(Config(pair, name, new Dictionary<string, object?> { ["requestBinding"] = "post" }), "", null);
        Assert.Equal(method, post.Config.SignatureMethod);
        var form = post.Login(new LoginOptions { RelayState = "/r" });
        var xml = Encoding.UTF8.GetString(Convert.FromBase64String(form.Fields!["SAMLRequest"]));
        Assert.True(IndependentXml.VerifyEnveloped(xml, "AuthnRequest", pair.Cert, method), name + " POST AuthnRequest does not verify");
        if (SignatureAlgorithms.XmlMethodOf(method.Uri) != null)
            Assert.True(World.VerifyOk(XmlUtil.Parse(xml, "the AuthnRequest"), pair.Cert));
        Write("saml-post--" + name, new JsonObject { ["kind"] = "saml_post", ["method"] = name, ["sig_alg"] = method.Uri, ["xml"] = xml, ["root"] = "AuthnRequest", ["sp_certificate_pem"] = pem, ["expect"] = "accepted" });

        var redirect = ServiceProvider.Create(Config(pair, name), "", null);
        var request = redirect.Login(new LoginOptions { RelayState = "/r" });
        var query = request.Url.Split('?', 2)[1];
        Assert.True(IndependentXml.VerifyRedirect(query, pair.Cert, method), name + " Redirect AuthnRequest does not verify");
        Write("saml-redirect--" + name, new JsonObject { ["kind"] = "saml_redirect", ["method"] = name, ["sig_alg"] = method.Uri, ["query"] = query, ["message_field"] = "SAMLRequest", ["root"] = "AuthnRequest", ["sp_certificate_pem"] = pem, ["expect"] = "accepted" });

        using var ars = new ArsServer();
        ars.Check = raw => IndependentXml.VerifyEnveloped(raw, "ArtifactResolve", pair.Cert, method);
        var artifact = ServiceProvider.Create(Config(pair, name, new Dictionary<string, object?> { ["responseBinding"] = "artifact" }, ars.Url), "", null);
        var started = artifact.Login(new LoginOptions());
        var art = World.ArtifactFor();
        ars.Put(art, World.ResponseXml(inResponseTo: started.Id));
        var who = artifact.Acs("GET", "/saml/acs?SAMLart=" + Uri.EscapeDataString(art), null, new[] { started.Id });
        Assert.Equal("alice-1234", who.NameId);
        var envelope = XmlUtil.Parse(ars.Received.Single(), "the envelope");
        var resolve = XmlUtil.Descendants(envelope, XmlUtil.NsSamlp, "ArtifactResolve")[0];
        Write("saml-artifact-resolve--" + name, new JsonObject { ["kind"] = "saml_post", ["method"] = name, ["sig_alg"] = method.Uri, ["xml"] = resolve.OuterXml, ["root"] = "ArtifactResolve", ["sp_certificate_pem"] = pem, ["expect"] = "accepted" });
    }

    [Fact]
    public void EveryOfferedMethodHasASignAndVerifyTest()
    {
        Assert.Equal(11, XmlSigning.Offered.Count);
        Assert.Equal(XmlSigning.Offered.Select(m => m.Name).OrderBy(n => n), KeyFor.Keys.OrderBy(n => n));
        foreach (var method in XmlSigning.Offered)
            Assert.Contains(method, XmlSigning.For(Pair(KeyFor[method.Name]).Key));
    }

    [Fact]
    public void TheMethodComesFromTheKeyAndTheOptionChoosesAmongItsOwn()
    {
        Assert.Equal("ecdsa-sha256", XmlSigning.Choose(Pair("ES256").Key, null).Name);
        Assert.Equal("ecdsa-sha384", XmlSigning.Choose(Pair("ES384").Key, null).Name);
        Assert.Equal("ecdsa-sha512", XmlSigning.Choose(Pair("ES512").Key, null).Name);
        Assert.Equal("ecdsa-sha384", XmlSigning.Choose(Pair("ES256").Key, "ecdsa-sha384").Name);
        Assert.Equal("rsa-sha256", XmlSigning.Choose(Pair("RS256").Key, null).Name);
        Assert.Equal("rsa-sha512", XmlSigning.Choose(Pair("RS256").Key, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512").Name);
        Assert.Equal("ml-dsa-65", XmlSigning.Choose(Pair("ML-DSA-65").Key, null).Name);
        World.Rejects(() => ServiceProvider.Create(Config(Pair("ML-DSA-65"), "ml-dsa-44"), "", null), "config", "does not fit the ML-DSA-65 key");
        World.Rejects(() => ServiceProvider.Create(Config(Pair("RS256"), "ecdsa-sha256"), "", null), "config", "does not fit the RSA-3072 key");
        World.Rejects(() => ServiceProvider.Create(Config(Pair("RS256"), "rsa-sha1"), "", null), "config", "signatureAlgorithm rsa-sha1 is not one of");
        var rsa = ServiceProvider.Create(Config(Pair("RS256"), null), "", null);
        Assert.Equal("rsa-sha256", rsa.Config.SignatureMethod.Name);
        Assert.NotNull(rsa.Config.PrivateKey);
    }

    [Fact]
    public void KeysIyaStsWouldRefuseAreRefusedAtCreation()
    {
        using var k1 = ECDsa.Create(ECCurve.CreateFromFriendlyName("secP256k1"));
        var k1Key = JwsSigningKey.FromPem(k1.ExportPkcs8PrivateKeyPem());
        World.Rejects(() => XmlSigning.Choose(k1Key, null), "config", "secp256k1.*cannot sign SAML messages");
        var ed = JwsSigningKey.Generate("EdDSA");
        World.Rejects(() => XmlSigning.Choose(ed, null), "config", "Ed25519.*cannot sign SAML messages");
        var composite = JwsSigningKey.Generate("ML-DSA-65-ES256");
        World.Rejects(() => XmlSigning.Choose(composite, null), "config", "cannot sign SAML messages");
        using var small = RSA.Create(1024);
        World.Rejects(() => ServiceProvider.Create(World.TestConfig(new Dictionary<string, object?> { ["privateKey"] = small.ExportPkcs8PrivateKeyPem() }), "", null), "config", "1024 bits; at least 2048");
        using var brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        World.Rejects(() => ServiceProvider.Create(World.TestConfig(new Dictionary<string, object?> { ["privateKey"] = brainpool.ExportPkcs8PrivateKeyPem() }), "", null), "config", "brainpoolP256r1");
        World.Rejects(() => ServiceProvider.Create(Config(Pair("ML-DSA-44"), null, new Dictionary<string, object?> { ["certificate"] = Pair("ML-DSA-65").Cert.ExportCertificatePem() }), "", null), "config", "not for the private key");
    }

    // ------------------------------------------------------------------ decryption and metadata

    static string KeyDescriptors(ServiceProvider sp) => string.Join("|", XmlUtil.Descendants(XmlUtil.Parse(SamlMetadata.MetadataDocument(sp.Config), "metadata"), XmlUtil.NsMd, "KeyDescriptor").Select(k => k.GetAttribute("use")));

    static List<string> MetadataMethods(ServiceProvider sp) =>
        XmlUtil.Descendants(XmlUtil.Parse(SamlMetadata.MetadataDocument(sp.Config), "metadata"), XmlUtil.NsMd, "EncryptionMethod").Select(e => e.GetAttribute("Algorithm")).ToList();

    [Fact]
    public void AnRsaKeyDecryptsAndIsPublishedForEncryptionWithExactlyWhatIsAccepted()
    {
        var sp = World.MustSp();
        Assert.Equal("RSA", sp.Config.DecryptionKey!.KeyType);
        Assert.Equal("signing|encryption", KeyDescriptors(sp));
        Assert.Equal(new[] { "http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2009/xmlenc11#aes192-gcm", "http://www.w3.org/2009/xmlenc11#aes128-gcm", XmlDecryption.RsaOaep, XmlDecryption.RsaOaepMgf1p }, MetadataMethods(sp));
        var cbc = World.MustSp(new Dictionary<string, object?> { ["allowCbcEncryption"] = true });
        Assert.Contains("http://www.w3.org/2001/04/xmlenc#aes256-cbc", MetadataMethods(cbc));
    }

    [Fact]
    public void AnEcKeyDecryptsEcdhEsButIsNotPublishedForEncryption()
    {
        var pair = Pair("ES256");
        var sp = ServiceProvider.Create(Config(pair, null), "", null);
        Assert.Equal("EC P-256", sp.Config.DecryptionKey!.Kind);
        // iya-sts refuses SP metadata with an EC encryption key (rcbj/iya-sts#2710).
        Assert.Equal("signing", KeyDescriptors(sp));
        var made = World.SignedAssertion(inResponseTo: "_r").Xml;
        var encrypted = TestXmlEnc.Encrypt(made, sp.Config.DecryptionKey, "http://www.w3.org/2009/xmlenc11#aes256-gcm").OuterXml;
        var who = World.PostAcs(sp, World.ResponseXml(inResponseTo: "_r", sign: true, assertion: encrypted, hasAssertion: true), "_r", null);
        Assert.True(who.Encrypted);
        Assert.Equal("alice-1234", who.NameId);
    }

    [Fact]
    public void AnMlKemEncryptionKeyDecryptsAndIsPublished()
    {
        var pair = Pair("ML-DSA-65");
        using var kem = XmlDecryptionKey.GenerateMlKem("ml-kem-768");
        var cert = XmlSigning.EncryptionCertificate(kem, Keys.ServiceProviderSubject("outbound test SP encryption", World.SpEntity), pair.Key, Keys.ServiceProviderSubject("outbound test SP", World.SpEntity), 30);
        Assert.Equal("2.16.840.1.101.3.4.4.2", cert.PublicKey.Oid.Value);
        var sp = ServiceProvider.Create(Config(pair, null, new Dictionary<string, object?>
        {
            ["encryptionKey"] = kem.ExportPkcs8Pem(),
            ["encryptionCertificate"] = cert.ExportCertificatePem(),
            ["wantAssertionsEncrypted"] = true,
        }), "", null);
        Assert.Equal("signing|encryption", KeyDescriptors(sp));
        Assert.Equal(XmlDecryption.KemPrefix + "ml-kem-768", MetadataMethods(sp).Last());
        var made = World.SignedAssertion(inResponseTo: "_r").Xml;
        var encrypted = TestXmlEnc.Encrypt(made, sp.Config.DecryptionKey!, "http://www.w3.org/2009/xmlenc11#aes256-gcm").OuterXml;
        Assert.Equal("alice-1234", World.PostAcs(sp, World.ResponseXml(inResponseTo: "_r", sign: true, assertion: encrypted, hasAssertion: true), "_r", null).NameId);
        using var other = XmlDecryptionKey.GenerateMlKem("ml-kem-768");
        var wrong = TestXmlEnc.Encrypt(made, other, "http://www.w3.org/2009/xmlenc11#aes256-gcm").OuterXml;
        World.Rejects(() => World.PostAcs(sp, World.ResponseXml(inResponseTo: "_r", sign: true, assertion: wrong, hasAssertion: true), "_r", null), "decryption", "^the encrypted content could not be decrypted$");
    }

    [Fact]
    public void APostQuantumSigningKeyAloneCannotDecrypt()
    {
        var pair = Pair("ML-DSA-44");
        var sp = ServiceProvider.Create(Config(pair, null), "", null);
        Assert.Null(sp.Config.DecryptionKey);
        Assert.Equal("signing", KeyDescriptors(sp));
        World.Rejects(() => ServiceProvider.Create(Config(pair, null, new Dictionary<string, object?> { ["wantAssertionsEncrypted"] = true }), "", null), "config", "wantAssertionsEncrypted needs a key to decrypt with");
        using var kem = XmlDecryptionKey.GenerateMlKem("ml-kem-512");
        World.Rejects(() => ServiceProvider.Create(Config(pair, null, new Dictionary<string, object?> { ["encryptionKey"] = kem.ExportPkcs8Pem() }), "", null), "config", "go together");
        World.Rejects(() => ServiceProvider.Create(Config(pair, null, new Dictionary<string, object?> { ["encryptionKey"] = kem.ExportPkcs8Pem(), ["encryptionCertificate"] = pair.Cert.ExportCertificatePem() }), "", null), "config", "encryptionCertificate is not for encryptionKey");
    }

    [Fact]
    public void GenerateKeysMakesEveryKeyTypeAndAnMlKemEncryptionPair()
    {
        var subject = Keys.ServiceProviderSubject("generated SP", World.SpEntity);
        foreach (var keyType in Keys.KeyTypes.Keys)
        {
            using var pair = Keys.CreateSelfSignedKeyPair(subject, 30, keyType, 2048);
            Assert.Contains("CN=generated SP", pair.Certificate.Subject);
            var extra = new Dictionary<string, object?> { ["privateKey"] = pair.PrivateKeyPem, ["certificate"] = pair.CertificatePem };
            if (keyType.StartsWith("ml-dsa", StringComparison.Ordinal))
            {
                var encryptionSubject = new CertificateSubject("generated SP encryption", subject.Organization, subject.Uris);
                using var encryption = Keys.CreateEncryptionKeyPair("ml-kem-1024", encryptionSubject, pair, subject, 30);
                Assert.Equal("2.16.840.1.101.3.4.4.3", encryption.Certificate.PublicKey.Oid.Value);
                Assert.Equal(pair.Certificate.Subject, encryption.Certificate.Issuer);
                extra["encryptionKey"] = encryption.PrivateKeyPem;
                extra["encryptionCertificate"] = encryption.CertificatePem;
            }
            var sp = ServiceProvider.Create(World.TestConfig(extra), "", null);
            Assert.Equal(XmlSigning.For(JwsSigningKey.FromPem(pair.PrivateKeyPem))[0], sp.Config.SignatureMethod);
            if (keyType.StartsWith("ml-dsa", StringComparison.Ordinal)) Assert.Equal("ML-KEM-1024", sp.Config.DecryptionKey!.Kind);
        }
        World.Rejects(() => Keys.CreateSelfSignedKeyPair(subject, 30, "ed25519"), "config", "key type must be one of");
    }

    static void Write(string name, JsonObject file)
    {
        var dir = Environment.GetEnvironmentVariable("OUTBOUND_ARTIFACTS");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        file["producer"] = "saml2-sp-csharp";
        File.WriteAllText(Path.Combine(dir, name + ".json"), file.ToJsonString());
    }
}

/// <summary>
/// An XML Signature and HTTP-Redirect signature check written apart from the library: the .NET
/// exclusive C14N transform, and RSA, ECDSA (raw r || s), ML-DSA and SLH-DSA by the certificate.
/// </summary>
static class IndependentXml
{
    const string Ds = "http://www.w3.org/2000/09/xmldsig#";

    public static bool VerifyEnveloped(string xml, string root, X509Certificate2 cert, XmlSigning.Method method)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(xml);
        var target = doc.GetElementsByTagName(root, "urn:oasis:names:tc:SAML:2.0:protocol").OfType<XmlElement>().Single();
        var signature = target.ChildNodes.OfType<XmlElement>().Single(e => e.LocalName == "Signature" && e.NamespaceURI == Ds);
        var signedInfo = signature.ChildNodes.OfType<XmlElement>().Single(e => e.LocalName == "SignedInfo");
        string Algorithm(string local) => ((XmlElement)signedInfo.GetElementsByTagName(local, Ds)[0]!).GetAttribute("Algorithm");
        if (Algorithm("SignatureMethod") != method.Uri || Algorithm("DigestMethod") != method.DigestUri) return false;
        if (Algorithm("CanonicalizationMethod") != SignedXml.XmlDsigExcC14NTransformUrl) return false;
        var reference = (XmlElement)signedInfo.GetElementsByTagName("Reference", Ds)[0]!;
        if (reference.GetAttribute("URI") != "#" + target.GetAttribute("ID")) return false;
        var copy = (XmlElement)target.CloneNode(true);
        copy.RemoveChild(copy.ChildNodes.OfType<XmlElement>().Single(e => e.LocalName == "Signature" && e.NamespaceURI == Ds));
        var digest = Hash(method.Hash, Exclusive(copy));
        if (Convert.ToBase64String(digest) != reference.GetElementsByTagName("DigestValue", Ds)[0]!.InnerText) return false;
        var value = Convert.FromBase64String(signature.GetElementsByTagName("SignatureValue", Ds)[0]!.InnerText);
        return VerifyRaw(method, cert, Exclusive(signedInfo), value);
    }

    public static bool VerifyRedirect(string query, X509Certificate2 cert, XmlSigning.Method method)
    {
        var parts = query.Split(new[] { "&Signature=" }, 2, StringSplitOptions.None);
        var sigAlg = parts[0].Split('&').Single(p => p.StartsWith("SigAlg=", StringComparison.Ordinal))["SigAlg=".Length..];
        if (Uri.UnescapeDataString(sigAlg) != method.Uri) return false;
        return VerifyRaw(method, cert, Encoding.ASCII.GetBytes(parts[0]), Convert.FromBase64String(Uri.UnescapeDataString(parts[1])));
    }

    static byte[] Exclusive(XmlElement element)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.AppendChild(doc.ImportNode(element, true));
        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(doc);
        using var output = (Stream)transform.GetOutput(typeof(Stream));
        using var memory = new MemoryStream();
        output.CopyTo(memory);
        return memory.ToArray();
    }

    static byte[] Hash(HashAlgorithmName name, byte[] data) => name.Name switch
    {
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        _ => SHA256.HashData(data),
    };

    static bool VerifyRaw(XmlSigning.Method method, X509Certificate2 cert, byte[] data, byte[] signature)
    {
        if (method.KeyType == "RSA") return cert.GetRSAPublicKey()!.VerifyData(data, signature, method.Hash, RSASignaturePadding.Pkcs1);
        if (method.KeyType == "EC") return cert.GetECDsaPublicKey()!.VerifyData(data, signature, method.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var key = PublicKeyFactory.CreateKey(cert.PublicKey.ExportSubjectPublicKeyInfo());
        Org.BouncyCastle.Crypto.ISigner signer = key switch
        {
            MLDsaPublicKeyParameters ml => new MLDsaSigner(ml.Parameters, false),
            SlhDsaPublicKeyParameters slh => new SlhDsaSigner(slh.Parameters, false),
            _ => throw new InvalidOperationException("not a post-quantum key"),
        };
        signer.Init(false, key);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }
}
