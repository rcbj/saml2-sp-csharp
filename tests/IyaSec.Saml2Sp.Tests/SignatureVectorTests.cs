// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using IyaSec.Saml;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// The interop vectors in vectors/ (see vectors/README.md). Every valid JWS verifies through the
/// Shared Signals receiver's Jws.VerifyCompact and every valid XML signature through the signature
/// check the ACS runs on Responses and assertions; every invalid one is refused with the normal
/// signature error. Every algorithm and XML method the library lists must have a vector that verifies.
/// </summary>
public class SignatureVectorTests
{
    static readonly string Dir = Path.Combine(AppContext.BaseDirectory, "vectors");

    static JsonObject Vector(string file) => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, file)))!.AsObject();

    static IEnumerable<JsonObject> Index(string kind) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "index.json")))!["vectors"]!.AsArray()
            .Select(item => item!.AsObject())
            .Where(item => (string?)item["kind"] == kind);

    public static IEnumerable<object[]> JwsFiles() => Index("jws").Select(item => new object[] { (string)item["file"]! });

    public static IEnumerable<object[]> XmlFiles() => Index("xml").Select(item => new object[] { (string)item["file"]! });

    static List<Dictionary<string, object?>> Keys(JsonObject vector) =>
        ((List<object?>)JsonMaps.Parse(vector["jwks"]!["keys"]!.ToJsonString())!).Select(key => (Dictionary<string, object?>)key!).ToList();

    [Fact]
    public void TheVectorsAreAllPresent()
    {
        Assert.Equal(146, Index("jws").Count());
        Assert.Equal(33, Index("xml").Count());
        Assert.All(Index("jws").Concat(Index("xml")), item => Assert.True(File.Exists(Path.Combine(Dir, (string)item["file"]!)), (string)item["file"]!));
    }

    [Theory]
    [MemberData(nameof(JwsFiles))]
    public void EveryJwsVectorGetsItsVerdict(string file)
    {
        var vector = Vector(file);
        var alg = (string)vector["alg"]!;
        var token = (string)vector["token"]!;
        if (alg.StartsWith("HS", StringComparison.Ordinal))
        {
            // A transmitter signs a SET with its private key; a shared secret is never accepted.
            World.Rejects(() => Jws.VerifyCompact(token, Keys(vector)), "signature", "which this receiver does not verify");
            return;
        }
        if ((string)vector["expect"]! == "valid")
        {
            var (header, payload) = Jws.VerifyCompact(token, Keys(vector));
            Assert.Equal((string)vector["payload"]!["jti"]!, payload["jti"]);
            Assert.Equal(alg, header["alg"]);
            return;
        }
        World.Rejects(() => Jws.VerifyCompact(token, Keys(vector)), "signature", "does not verify against the transmitter's keys");
    }

    [Theory]
    [MemberData(nameof(XmlFiles))]
    public void EveryXmlVectorGetsItsVerdict(string file)
    {
        var vector = Vector(file);
        var (root, cert) = Document(vector);
        if ((string)vector["expect"]! == "valid")
        {
            Assert.NotNull(Canon.VerifySigned(root, new[] { cert }, "the " + vector["signed_element"]));
            return;
        }
        World.Rejects(() => Canon.VerifySigned(root, new[] { cert }, "the " + vector["signed_element"]), "signature", "does not verify against the identity provider's certificate");
    }

    [Fact]
    public void EveryListedAlgorithmHasAVectorThatVerifies()
    {
        var proven = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in Index("jws").Where(item => (string?)item["expect"] == "valid"))
        {
            var vector = Vector((string)item["file"]!);
            var alg = (string)vector["alg"]!;
            if (alg.StartsWith("HS", StringComparison.Ordinal)) continue;
            Jws.VerifyCompact((string)vector["token"]!, Keys(vector));
            proven.Add(alg);
        }
        // iya-sts never emits the RFC 9864 name in a JWS; other transmitters may, so it is proven with a key made here.
        var (token, members) = SignFresh("Ed25519");
        var jwk = Jwk(members);
        Assert.Equal("Ed25519", Jws.VerifyCompact(token, new[] { jwk }).Header["alg"]);
        proven.Add("Ed25519");
        Assert.All(SignatureAlgorithms.Jws, alg => Assert.Contains(alg, proven));
    }

    [Fact]
    public void EveryListedXmlMethodHasAVectorThatVerifies()
    {
        var proven = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in Index("xml").Where(item => (string?)item["expect"] == "valid"))
        {
            var vector = Vector((string)item["file"]!);
            var (root, cert) = Document(vector);
            Assert.NotNull(Canon.VerifySigned(root, new[] { cert }, "the message"));
            proven.Add((string)vector["method_uri"]!);
        }
        Assert.All(SignatureAlgorithms.Xml, method => Assert.Contains(method.Uri, proven));
    }

    [Fact]
    public void EdDsaVerifiesBothCurvesAndTheCurveMustMatchTheKey()
    {
        foreach (var (file, other) in new[] { ("jws/EdDSA-ed448.json", "Ed25519"), ("jws/EdDSA-ed25519.json", "Ed448") })
        {
            var vector = Vector(file);
            var token = (string)vector["token"]!;
            Jws.VerifyCompact(token, Keys(vector));
            var relabelled = Keys(vector).Select(key => new Dictionary<string, object?>(key) { ["crv"] = other }).ToList();
            World.Rejects(() => Jws.VerifyCompact(token, relabelled), "signature", "does not verify");
        }
    }

    [Fact]
    public void AnXmlSignatureIsCheckedOnlyAgainstTheConfiguredCertificate()
    {
        // The KeyInfo certificate is the signer's; the configured one is another key of the same kind.
        var vector = Vector("xml/ml-dsa-65--wrong-cert.json");
        var (root, cert) = Document(vector);
        World.Rejects(() => Canon.VerifySigned(root, new[] { cert }, "the assertion"), "signature", "does not verify");
    }

    [Theory]
    [InlineData("xml/ml-dsa-44.json")]
    [InlineData("xml/slh-dsa-sha2-128s.json")]
    [InlineData("xml/ecdsa-sha384.json")]
    public void APostQuantumOrEcCertificateFromMetadataVerifies(string file)
    {
        var vector = Vector(file);
        var body = string.Concat(((string)vector["certificate_pem"]!).Split('\n').Where(line => !line.StartsWith("-----", StringComparison.Ordinal)));
        var metadata = SamlMetadata.ReadIdpMetadata(
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"https://sts.example.test/realms/interop\">" +
            "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + body +
            "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
            "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sts.example.test/sso\"/></md:IDPSSODescriptor></md:EntityDescriptor>");
        var (root, _) = Document(vector);
        Assert.NotNull(Canon.VerifySigned(root, metadata.Certs, "the assertion"));
    }

    /// <summary>
    /// The vector's assertion inside a samlp:Response that declares xmlns:samlp (and other
    /// namespaces the assertion does not use). A Reference without a canonicalization Transform is
    /// inclusive Canonical XML 1.0 over the element in its document (XMLDSig 4.4.3.2), whose
    /// namespace axis holds the Response's declarations: iya-sts's ECDSA assertions list no
    /// exc-c14n Transform, so their digest no longer matches (rcbj/iya-sts#2692), as in every other
    /// verifier. RSA and post-quantum assertions list exc-c14n and still verify.
    /// </summary>
    [Theory]
    [InlineData("xml/ecdsa-sha256.json", false)]
    [InlineData("xml/ecdsa-sha384.json", false)]
    [InlineData("xml/rsa-sha256.json", true)]
    [InlineData("xml/rsa-sha384.json", true)]
    [InlineData("xml/rsa-sha512.json", true)]
    [InlineData("xml/ml-dsa-44.json", true)]
    [InlineData("xml/ml-dsa-65.json", true)]
    [InlineData("xml/ml-dsa-87.json", true)]
    [InlineData("xml/slh-dsa-sha2-128s.json", true)]
    public void AnAssertionNestedInAResponseIsCanonicalizedInItsDocument(string file, bool verifies)
    {
        var vector = Vector(file);
        var cert = IyaSec.Saml.Keys.LoadCertificate((string)vector["certificate_pem"]!);
        string Wrapped() =>
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" ID=\"_nested\" Version=\"2.0\" IssueInstant=\"2026-12-12T00:00:00Z\">" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
            (string)vector["assertion_xml"]! + "</samlp:Response>";
        System.Xml.XmlElement Nested() => XmlUtil.Children(XmlUtil.Parse(Wrapped(), "the vector"), XmlUtil.NsSaml, "Assertion")[0];
        if (verifies)
            Assert.NotNull(Canon.VerifySigned(Nested(), new[] { cert }, "the assertion"));
        else
            World.Rejects(() => Canon.VerifySigned(Nested(), new[] { cert }, "the assertion"), "signature", "does not verify against the identity provider's certificate");

        // The same through the ACS: an unsolicited, unsigned Response carrying the assertion.
        var metadata = "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"https://sts.example.test/realms/interop\">" +
                       "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
                       Convert.ToBase64String(cert.RawData) + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
                       "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sts.example.test/sso\"/></md:IDPSSODescriptor></md:EntityDescriptor>";
        var sp = World.MustSp(new Dictionary<string, object?> { ["idpMetadata"] = metadata, ["allowUnsolicited"] = true });
        var ex = Assert.Throws<SamlException>(() => World.PostAcs(sp, Wrapped(), "", null));
        if (verifies)
            Assert.NotEqual("signature", ex.Code); // past the signature; the vector's audience and times are not this SP's
        else
        {
            Assert.Equal("signature", ex.Code);
            Assert.Contains("the assertion's signature does not verify", ex.Message, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("xml/ecdsa-sha256.json")]
    [InlineData("xml/ecdsa-sha384.json")]
    public void AnEcdsaAssertionVerifiesWhereItIsTheDocumentAndInAContextThatDeclaresNothingElse(string file)
    {
        var vector = Vector(file);
        var cert = IyaSec.Saml.Keys.LoadCertificate((string)vector["certificate_pem"]!);
        Assert.NotNull(Canon.VerifySigned(Document(vector).Root, new[] { cert }, "the assertion"));
        // A parent that declares only what the assertion already declares adds nothing to its namespace axis.
        var parent = XmlUtil.Parse("<saml:Wrapper xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">" + (string)vector["assertion_xml"]! + "</saml:Wrapper>", "the vector");
        Assert.NotNull(Canon.VerifySigned(XmlUtil.Children(parent, XmlUtil.NsSaml, "Assertion")[0], new[] { cert }, "the assertion"));
        // An inherited xml:* attribute is part of inclusive C14N of a document subset (C14N 1.0 section 2.4).
        var lang = XmlUtil.Parse("<saml:Wrapper xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xml:lang=\"en\">" + (string)vector["assertion_xml"]! + "</saml:Wrapper>", "the vector");
        World.Rejects(() => Canon.VerifySigned(XmlUtil.Children(lang, XmlUtil.NsSaml, "Assertion")[0], new[] { cert }, "the assertion"), "signature", "does not verify");
    }

    static (System.Xml.XmlElement Root, System.Security.Cryptography.X509Certificates.X509Certificate2 Cert) Document(JsonObject vector)
    {
        var xml = (string)(vector["assertion_xml"] ?? vector["response_xml"])!;
        return (XmlUtil.Parse(xml, "the vector"), IyaSec.Saml.Keys.LoadCertificate((string)vector["certificate_pem"]!));
    }

    static string B64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [Theory]
    [MemberData(nameof(RoundTripAlgorithms))]
    public void ASignatureMadeHereVerifiesAndAnAlteredOneDoesNot(string name)
    {
        var (token, jwk) = SignFresh(name);
        var verified = Jws.VerifyCompact(token, new[] { Jwk(jwk) });
        Assert.Equal("round-trip-" + name, verified.Payload["jti"]);
        var at = token.LastIndexOf('.') + 2;
        var altered = token[..at] + (token[at] == 'A' ? 'B' : 'A') + token[(at + 1)..];
        Assert.Throws<SamlException>(() => Jws.VerifyCompact(altered, new[] { Jwk(jwk) }));
    }

    static Dictionary<string, object?> Jwk(Dictionary<string, string> members) => members.ToDictionary(item => item.Key, item => (object?)item.Value);

    /// <summary>Algorithms the tests can sign with here (the platform, or BouncyCastle), for round trips.</summary>
    public static IEnumerable<object[]> RoundTripAlgorithms() => new[]
    {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
        "EdDSA/Ed25519", "EdDSA/Ed448", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
    }.Select(alg => new object[] { alg });

    /// <summary>A fresh key, a SET signed with it, and its public JWK (members as strings).</summary>
    static (string Token, Dictionary<string, string> Jwk) SignFresh(string name)
    {
        var parts = name.Split('/');
        var alg = parts[0];
        var jwk = new Dictionary<string, string> { ["kid"] = "round-trip", ["use"] = "sig" };
        Func<byte[], byte[]> sign;
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        static System.Security.Cryptography.HashAlgorithmName Sha(string alg) => alg[^3..] switch
        {
            "384" => System.Security.Cryptography.HashAlgorithmName.SHA384,
            "512" => System.Security.Cryptography.HashAlgorithmName.SHA512,
            _ => System.Security.Cryptography.HashAlgorithmName.SHA256,
        };
        if (alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal))
        {
            var rsa = System.Security.Cryptography.RSA.Create(2048);
            var p = rsa.ExportParameters(false);
            jwk["kty"] = "RSA"; jwk["n"] = B64(p.Modulus!); jwk["e"] = B64(p.Exponent!);
            var padding = alg[0] == 'P' ? System.Security.Cryptography.RSASignaturePadding.Pss : System.Security.Cryptography.RSASignaturePadding.Pkcs1;
            sign = data => rsa.SignData(data, Sha(alg), padding);
        }
        else if (alg.StartsWith("ES", StringComparison.Ordinal))
        {
            var (curve, crv) = alg switch
            {
                "ES384" => (System.Security.Cryptography.ECCurve.NamedCurves.nistP384, "P-384"),
                "ES512" => (System.Security.Cryptography.ECCurve.NamedCurves.nistP521, "P-521"),
                _ => (System.Security.Cryptography.ECCurve.NamedCurves.nistP256, "P-256"),
            };
            var ec = System.Security.Cryptography.ECDsa.Create(curve);
            var p = ec.ExportParameters(false);
            jwk["kty"] = "EC"; jwk["crv"] = crv; jwk["x"] = B64(p.Q.X!); jwk["y"] = B64(p.Q.Y!);
            sign = data => ec.SignData(data, Sha(alg), System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else if (alg is "EdDSA" or "Ed25519")
        {
            jwk["kty"] = "OKP";
            Org.BouncyCastle.Crypto.ISigner signer;
            if (parts.Length > 1 && parts[1] == "Ed448")
            {
                var key = new Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
                jwk["crv"] = "Ed448"; jwk["x"] = B64(key.GeneratePublicKey().GetEncoded());
                signer = new Org.BouncyCastle.Crypto.Signers.Ed448Signer(Array.Empty<byte>());
                signer.Init(true, key);
            }
            else
            {
                var key = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
                jwk["crv"] = "Ed25519"; jwk["x"] = B64(key.GeneratePublicKey().GetEncoded());
                signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
                signer.Init(true, key);
            }
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        else if (alg.StartsWith("ML-DSA", StringComparison.Ordinal))
        {
            var parameters = alg switch
            {
                "ML-DSA-65" => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65,
                "ML-DSA-87" => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_87,
                _ => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_44,
            };
            var generator = new Org.BouncyCastle.Crypto.Generators.MLDsaKeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.MLDsaKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();
            jwk["kty"] = "AKP"; jwk["alg"] = alg; jwk["pub"] = B64(((Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters)pair.Public).GetEncoded());
            var signer = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        else
        {
            var parameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters.slh_dsa_sha2_128s;
            var generator = new Org.BouncyCastle.Crypto.Generators.SlhDsaKeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.SlhDsaKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();
            jwk["kty"] = "AKP"; jwk["alg"] = alg; jwk["pub"] = B64(((Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters)pair.Public).GetEncoded());
            var signer = new Org.BouncyCastle.Crypto.Signers.SlhDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        var header = B64(System.Text.Encoding.UTF8.GetBytes("{\"alg\":\"" + alg + "\",\"kid\":\"round-trip\",\"typ\":\"secevent+jwt\"}"));
        var payload = B64(System.Text.Encoding.UTF8.GetBytes("{\"jti\":\"round-trip-" + name + "\"}"));
        var input = System.Text.Encoding.ASCII.GetBytes(header + "." + payload);
        return (header + "." + payload + "." + B64(sign(input)), jwk);
    }
}
