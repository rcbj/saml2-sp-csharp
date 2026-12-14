// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using IyaSec.Saml;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// HTTP-Redirect query signatures (SAML bindings section 3.4.4.1) on a Response sent to the ACS:
/// the same SignatureMethod URIs as XML signatures, each method only with a key of its own kind,
/// and RSA at least <see cref="SignatureAlgorithms.MinRsaBits"/> bits. Each case configures the
/// identity provider's metadata with a certificate made here and signs the query itself.
/// </summary>
public class RedirectSignatureTests
{
    const string Prefix = "http://www.w3.org/2001/04/xmldsig-more#";
    const string PqPrefix = "http://www.w3.org/2026/08/xmldsig-more#";

    /// <summary>A configured certificate and a signer for its private key.</summary>
    sealed record Signer(X509Certificate2 Cert, Func<byte[], byte[]> Sign);

    static X509Certificate2 SelfSigned(CertificateRequest request) =>
        X509CertificateLoader.LoadCertificate(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1)).RawData);

    static Signer Rsa(int bits, HashAlgorithmName hash)
    {
        var key = RSA.Create(bits);
        var cert = SelfSigned(new CertificateRequest("CN=redirect rsa", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        return new Signer(cert, data => key.SignData(data, hash, RSASignaturePadding.Pkcs1));
    }

    static Signer Ec(ECCurve curve, HashAlgorithmName hash, DSASignatureFormat format)
    {
        var key = ECDsa.Create(curve);
        var cert = SelfSigned(new CertificateRequest("CN=redirect ec", key, HashAlgorithmName.SHA256));
        return new Signer(cert, data => key.SignData(data, hash, format));
    }

    /// <summary>An ordinary certificate whose subjectPublicKeyInfo is the post-quantum key (RFC 9881, RFC 9909), issued by a throwaway RSA key.</summary>
    static X509Certificate2 PostQuantumCert(string oid, byte[] publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence()) writer.WriteObjectIdentifier(oid);
            writer.WriteBitString(publicKey);
        }
        var spki = PublicKey.CreateFromSubjectPublicKeyInfo(writer.Encode(), out _);
        var request = new CertificateRequest(new X500DistinguishedName("CN=redirect pq"), spki, HashAlgorithmName.SHA256);
        using var issuer = RSA.Create(2048);
        var made = request.Create(new X500DistinguishedName("CN=redirect pq issuer"), X509SignatureGenerator.CreateForRSA(issuer, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1), new byte[] { 1, 2, 3, 4 });
        return X509CertificateLoader.LoadCertificate(made.RawData);
    }

    static Signer MlDsa(string name)
    {
        var (parameters, oid) = name switch
        {
            "ml-dsa-65" => (MLDsaParameters.ml_dsa_65, "2.16.840.1.101.3.4.3.18"),
            "ml-dsa-87" => (MLDsaParameters.ml_dsa_87, "2.16.840.1.101.3.4.3.19"),
            _ => (MLDsaParameters.ml_dsa_44, "2.16.840.1.101.3.4.3.17"),
        };
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));
        var pair = generator.GenerateKeyPair();
        var cert = PostQuantumCert(oid, ((MLDsaPublicKeyParameters)pair.Public).GetEncoded());
        return new Signer(cert, data =>
        {
            var signer = new MLDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            signer.BlockUpdate(data, 0, data.Length);
            return signer.GenerateSignature();
        });
    }

    static Signer SlhDsa()
    {
        var parameters = SlhDsaParameters.slh_dsa_sha2_128s;
        var generator = new SlhDsaKeyPairGenerator();
        generator.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), parameters));
        var pair = generator.GenerateKeyPair();
        var cert = PostQuantumCert("2.16.840.1.101.3.4.3.20", ((SlhDsaPublicKeyParameters)pair.Public).GetEncoded());
        return new Signer(cert, data =>
        {
            var signer = new SlhDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            signer.BlockUpdate(data, 0, data.Length);
            return signer.GenerateSignature();
        });
    }

    /// <summary>A key of the method's own kind, signing as the method does.</summary>
    static Signer For(string method) => method switch
    {
        "rsa-sha256" => Rsa(2048, HashAlgorithmName.SHA256),
        "rsa-sha384" => Rsa(3072, HashAlgorithmName.SHA384),
        "rsa-sha512" => Rsa(4096, HashAlgorithmName.SHA512),
        "ecdsa-sha256" => Ec(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        "ecdsa-sha384" => Ec(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        "slh-dsa-sha2-128s" => SlhDsa(),
        _ => MlDsa(method),
    };

    static string Uri(string method) => (method.StartsWith("rsa", StringComparison.Ordinal) || method.StartsWith("ecdsa", StringComparison.Ordinal) ? Prefix : PqPrefix) + method;

    static ServiceProvider SpTrusting(X509Certificate2 cert)
    {
        var metadata = "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"" + World.IdpEntity + "\">" +
                       "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
                       Convert.ToBase64String(cert.RawData) + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
                       "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"" + World.SsoUrl + "\"/></md:IDPSSODescriptor></md:EntityDescriptor>";
        // The query signature is the only signature: the Response and its assertion are unsigned.
        return World.MustSp(new Dictionary<string, object?> { ["idpMetadata"] = metadata, ["wantAssertionsSigned"] = false });
    }

    static string Query(string sigAlgUri, Func<byte[], byte[]> sign)
    {
        var xml = World.ResponseXml(inResponseTo: "_r", assertion: World.AssertionXml(inResponseTo: "_r").Xml, hasAssertion: true);
        var encoded = Convert.ToBase64String(Bindings.DeflateRaw(Encoding.UTF8.GetBytes(xml)));
        var signed = "SAMLResponse=" + Bindings.UriEscape(encoded) + "&RelayState=" + Bindings.UriEscape("/redirect") + "&SigAlg=" + Bindings.UriEscape(sigAlgUri);
        return signed + "&Signature=" + Bindings.UriEscape(Convert.ToBase64String(sign(Encoding.UTF8.GetBytes(signed))));
    }

    static SamlLogin Acs(ServiceProvider sp, string query) => sp.Acs("GET", "/saml/acs?" + query, null, new[] { "_r" });

    static void Refused(ServiceProvider sp, string query, string pattern) => World.Rejects(() => Acs(sp, query), "signature", pattern);

    public static IEnumerable<object[]> Methods() => SignatureAlgorithms.Xml.Select(method => new object[] { method.Name });

    [Theory]
    [MemberData(nameof(Methods))]
    public void EveryXmlMethodVerifiesOnTheRedirectBindingWithAKeyOfItsKind(string method)
    {
        var signer = For(method);
        var who = Acs(SpTrusting(signer.Cert), Query(Uri(method), signer.Sign));
        Assert.Equal("redirect", who.Binding);
        Assert.Equal("/redirect", who.RelayState);
        Assert.Equal("alice-1234", who.NameId);
    }

    [Fact]
    public void AnEcdsaQuerySignatureMayBeDer()
    {
        var signer = Ec(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        Assert.Equal("redirect", Acs(SpTrusting(signer.Cert), Query(Uri("ecdsa-sha256"), signer.Sign)).Binding);
        var p384 = Ec(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
        Assert.Equal("redirect", Acs(SpTrusting(p384.Cert), Query(Uri("ecdsa-sha384"), p384.Sign)).Binding);
    }

    [Fact]
    public void RefusesAnRsaKeyUnder2048Bits()
    {
        var signer = Rsa(1024, HashAlgorithmName.SHA256);
        Refused(SpTrusting(signer.Cert), Query(Uri("rsa-sha256"), signer.Sign), "does not verify");
        var small = Rsa(2040, HashAlgorithmName.SHA512);
        Refused(SpTrusting(small.Cert), Query(Uri("rsa-sha512"), small.Sign), "does not verify");
    }

    [Theory]
    [InlineData(DSASignatureFormat.IeeeP1363FixedFieldConcatenation)]
    [InlineData(DSASignatureFormat.Rfc3279DerSequence)]
    public void RefusesAnRsaLabelSignedWithAnEcKey(DSASignatureFormat format)
    {
        var signer = Ec(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, format);
        var sp = SpTrusting(signer.Cert);
        Refused(sp, Query(Uri("rsa-sha256"), signer.Sign), "does not verify");
        // The same EC signature under its own label verifies, so only the label/key mismatch refuses it.
        Assert.Equal("redirect", Acs(sp, Query(Uri("ecdsa-sha256"), signer.Sign)).Binding);
    }

    [Fact]
    public void RefusesAMethodWithAKeyOfAnotherKind()
    {
        var rsa = Rsa(2048, HashAlgorithmName.SHA256);
        Refused(SpTrusting(rsa.Cert), Query(Uri("ecdsa-sha256"), rsa.Sign), "does not verify");
        var ml65 = MlDsa("ml-dsa-65");
        Refused(SpTrusting(ml65.Cert), Query(Uri("ml-dsa-44"), ml65.Sign), "does not verify");
        Refused(SpTrusting(ml65.Cert), Query(Uri("ml-dsa-87"), ml65.Sign), "does not verify");
        var slh = SlhDsa();
        Refused(SpTrusting(slh.Cert), Query(Uri("ml-dsa-44"), slh.Sign), "does not verify");
        var ml44 = MlDsa("ml-dsa-44");
        Refused(SpTrusting(ml44.Cert), Query(Uri("slh-dsa-sha2-128s"), ml44.Sign), "does not verify");
        Refused(SpTrusting(ml44.Cert), Query(Uri("rsa-sha256"), ml44.Sign), "does not verify");
    }

    [Fact]
    public void RefusesAMethodTheXmlPathDoesNotList()
    {
        var rsa = Rsa(2048, HashAlgorithmName.SHA1);
        var sp = SpTrusting(rsa.Cert);
        Refused(sp, Query("http://www.w3.org/2000/09/xmldsig#rsa-sha1", rsa.Sign), "which is refused");
        Refused(sp, Query(Prefix + "rsa-sha224", rsa.Sign), "which is refused");
        Refused(sp, Query("", rsa.Sign), "which is refused");
    }
}
