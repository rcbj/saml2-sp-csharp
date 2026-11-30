// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography.X509Certificates;
using IyaSec.Saml;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// The service provider's certificate names whose it is, as Rust's
/// service_provider_subject: CN=&lt;name&gt;, O=saml2-sp, and the entityID as
/// a subjectAltName URI. Never CN=localhost.
/// </summary>
public class SpCertificateTests
{
    const string EntityId = "http://localhost:3000/saml/metadata";

    [Fact]
    public void TheDemoSpCertificateNamesTheDemoAndItsEntityId()
    {
        var subject = Keys.ServiceProviderSubject("saml2-sp-csharp demo SP", EntityId);
        Assert.Equal("CN=saml2-sp-csharp demo SP, O=saml2-sp", subject.Name());
        using var pair = Keys.CreateSelfSignedKeyPair(subject, 30, 2048);
        var cert = pair.Certificate;
        Assert.Equal("saml2-sp-csharp demo SP", cert.GetNameInfo(X509NameType.SimpleName, false));
        var rdns = cert.SubjectName.EnumerateRelativeDistinguishedNames(reversed: false).Select(rdn => rdn.GetSingleElementType().Value + "=" + rdn.GetSingleElementValue()).ToList();
        // In encoded order: the common name, then the organization.
        Assert.Equal(new[] { "2.5.4.3=saml2-sp-csharp demo SP", "2.5.4.10=saml2-sp" }, rdns);
        Assert.DoesNotContain("localhost", cert.Subject, StringComparison.OrdinalIgnoreCase);
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        var uris = new List<string>();
        var reader = new System.Formats.Asn1.AsnReader(san.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        while (reader.HasData)
        {
            var tag = reader.PeekTag();
            if (tag.TagClass == System.Formats.Asn1.TagClass.ContextSpecific && tag.TagValue == 6)
                uris.Add(reader.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 6)));
            else reader.ReadEncodedValue();
        }
        Assert.Equal(new[] { EntityId }, uris);
    }

    [Fact]
    public void TheDefaultNameIsNotAHostAndANonUriEntityIdIsNoSan()
    {
        var subject = Keys.ServiceProviderSubject("", "my sp");
        Assert.Equal("CN=saml2-sp service provider, O=saml2-sp", subject.Name());
        Assert.Empty(subject.Uris);
        using var pair = Keys.CreateSelfSignedKeyPair(subject, 30, 2048);
        Assert.Empty(pair.Certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>());
        Assert.Equal("saml2-sp service provider", Keys.ServiceProviderSubject(null, null).CommonName);
    }
}
