// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace IyaSec.Saml;

static class Canon
{
    /// <summary>
    /// Signs the element with ID <paramref name="elementId"/> with an enveloped signature: exclusive
    /// C14N, the method's Reference digest, and the SignatureMethod <paramref name="method"/>.
    /// </summary>
    internal static string SignEnveloped(string xml, string elementId, JwsSigningKey key, XmlSigning.Method method, X509Certificate2 cert)
    {
        var root = XmlUtil.Parse(xml, "the message to sign");
        var target = XmlUtil.ElementById(root, elementId) ?? throw new SamlException("signature", "no element has ID " + elementId);
        var digest = Convert.ToBase64String(Digest(method.Hash, Exclusive(target)));
        var signature = SignatureElement(root.OwnerDocument!, elementId, digest, method, cert);
        InsertAfterIssuer(target, signature);
        var signedInfo = XmlUtil.Children(signature, XmlUtil.NsDsig, "SignedInfo")[0];
        var value = XmlSignatureProviders.SignValue(method.Uri, method.Hash, key, method.JwsAlg, Exclusive(signedInfo));
        XmlUtil.Children(signature, XmlUtil.NsDsig, "SignatureValue")[0].InnerText = Convert.ToBase64String(value);
        return root.OuterXml;
    }

    internal static string? VerifySigned(XmlElement element, IReadOnlyList<X509Certificate2> certs, string what)
    {
        var signatures = XmlUtil.Children(element, XmlUtil.NsDsig, "Signature");
        if (signatures.Count > 1)
            throw new SamlException("validation", "<" + element.LocalName + "> has more than one <Signature>");
        if (signatures.Count == 0) return null;
        var signature = signatures[0];
        var elementId = XmlUtil.AttrOr(element, "ID");
        if (elementId.Length == 0)
            throw new SamlException("signature", what + " is signed but has no ID for the signature to refer to");
        var signedInfo = XmlUtil.One(signature, XmlUtil.NsDsig, "SignedInfo") ?? throw new SamlException("signature", what + "'s signature has no SignedInfo");
        var c14n = AlgorithmOf(signedInfo, "CanonicalizationMethod");
        if (!AllowedC14N(c14n))
            throw new SamlException("signature", what + "'s signature uses the canonicalization " + OrNone(c14n) + ", which is refused");
        var sigAlg = AlgorithmOf(signedInfo, "SignatureMethod");
        if (SignatureAlgorithms.XmlMethodOf(sigAlg) == null)
            throw new SamlException("signature", what + "'s signature uses " + OrNone(sigAlg) + ", which is refused (accepted: " + string.Join(", ", SignatureAlgorithms.Xml.Select(m => m.Name)) + "; SHA-1 is not accepted)");
        var refs = XmlUtil.Children(signedInfo, XmlUtil.NsDsig, "Reference");
        if (refs.Count != 1)
            throw new SamlException("signature", what + "'s signature has " + refs.Count + " references; exactly one is accepted");
        var reference = refs[0];
        var uri = XmlUtil.AttrOr(reference, "URI");
        if (uri != "#" + elementId)
            throw new SamlException("signature", what + "'s signature refers to " + OrNothing(uri) + ", not to " + what + " itself (#" + elementId + ")");
        var digestAlg = AlgorithmOf(reference, "DigestMethod");
        if (!AlgorithmTable.Has(AlgorithmTable.XmlDigest, digestAlg))
            throw new SamlException("signature", what + "'s signature digests with " + OrNone(digestAlg) + ", which is refused");
        var transforms = new List<XmlElement>();
        var transformsEl = XmlUtil.One(reference, XmlUtil.NsDsig, "Transforms");
        if (transformsEl != null) transforms = XmlUtil.Children(transformsEl, XmlUtil.NsDsig, "Transform");
        foreach (var transform in transforms)
        {
            var alg = XmlUtil.AttrOr(transform, "Algorithm");
            if (alg != SignedXml.XmlDsigEnvelopedSignatureTransformUrl && !AllowedC14N(alg))
                throw new SamlException("signature", what + "'s signature uses the transform " + OrNone(alg) + ", which is refused");
        }
        if (certs.Count == 0)
            throw new SamlException("signature", "no signing certificate is known for the identity provider, so " + what + " cannot be verified");
        try
        {
            Convert.FromBase64String(Compact(XmlUtil.One(signature, XmlUtil.NsDsig, "SignatureValue")));
        }
        catch (FormatException ex)
        {
            throw new SamlException("signature", what + "'s signature does not verify against the identity provider's certificate: the signature value is not base64", ex);
        }
        try
        {
            Convert.FromBase64String(Compact(XmlUtil.One(reference, XmlUtil.NsDsig, "DigestValue")));
        }
        catch (FormatException ex)
        {
            throw new SamlException("signature", what + "'s signature does not verify against the identity provider's certificate: the digest is not base64", ex);
        }
        // SignedXml (XmlSignatureProviders) resolves the one Reference to this element only, runs the
        // Transforms, digests, and checks the SignatureValue with the method's provider.
        if (!XmlSignatureProviders.Usable(sigAlg))
            throw new SamlException("signature", what + "'s signature uses " + sigAlg + ", and another implementation is registered in this process (CryptoConfig) for it or for an algorithm it uses, so it is not checked");
        var verified = false;
        foreach (var cert in certs)
        {
            if (XmlSignatureProviders.Verify(signature, element, elementId, sigAlg, cert))
            {
                verified = true;
                break;
            }
        }
        if (!verified)
            throw new SamlException("signature", what + "'s signature does not verify against the identity provider's certificate: the signature does not verify");
        signature.ParentNode!.RemoveChild(signature);
        return EncodingOf(Exclusive(element));
    }

    /// <summary>The element on its own as exclusive Canonical XML (System.Security.Cryptography.Xml's transform).</summary>
    static byte[] Exclusive(XmlElement element)
    {
        var transform = new XmlDsigExcC14NTransform();
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(element.OuterXml);
        transform.LoadInput(doc);
        using var stream = (Stream)transform.GetOutput()!;
        if (stream.CanSeek) stream.Position = 0;
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return copy.ToArray();
    }

    static byte[] Digest(HashAlgorithmName name, byte[] data) => name.Name switch
    {
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        _ => SHA256.HashData(data),
    };

    static bool AllowedC14N(string alg) => AlgorithmTable.Has(AlgorithmTable.XmlCanonicalization, alg);

    static string AlgorithmOf(XmlElement parent, string local)
    {
        var found = XmlUtil.One(parent, XmlUtil.NsDsig, local);
        return found == null ? "" : XmlUtil.AttrOr(found, "Algorithm");
    }

    static string Compact(XmlNode? el) => el == null ? "" : string.Join("", el.InnerText.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    static string EncodingOf(byte[] data) => System.Text.Encoding.UTF8.GetString(data);

    static string OrNone(string value) => value.Length == 0 ? "(none)" : value;
    static string OrNothing(string value) => value.Length == 0 ? "(nothing)" : value;

    static XmlElement SignatureElement(XmlDocument doc, string elementId, string digest, XmlSigning.Method method, X509Certificate2 cert)
    {
        var xml = "<ds:Signature xmlns:ds=\"" + SignedXml.XmlDsigNamespaceUrl + "\"><ds:SignedInfo xmlns:ds=\"" + SignedXml.XmlDsigNamespaceUrl + "\">" +
                  "<ds:CanonicalizationMethod Algorithm=\"" + SignedXml.XmlDsigExcC14NTransformUrl + "\"></ds:CanonicalizationMethod>" +
                  "<ds:SignatureMethod Algorithm=\"" + method.Uri + "\"></ds:SignatureMethod>" +
                  "<ds:Reference URI=\"#" + elementId + "\"><ds:Transforms>" +
                  "<ds:Transform Algorithm=\"" + SignedXml.XmlDsigEnvelopedSignatureTransformUrl + "\"></ds:Transform>" +
                  "<ds:Transform Algorithm=\"" + SignedXml.XmlDsigExcC14NTransformUrl + "\"></ds:Transform></ds:Transforms>" +
                  "<ds:DigestMethod Algorithm=\"" + method.DigestUri + "\"></ds:DigestMethod>" +
                  "<ds:DigestValue>" + digest + "</ds:DigestValue></ds:Reference></ds:SignedInfo>" +
                  "<ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
                  Keys.CertBody(cert) + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>";
        var holder = new XmlDocument { PreserveWhitespace = true };
        holder.LoadXml(xml);
        return (XmlElement)doc.ImportNode(holder.DocumentElement!, true);
    }

    static void InsertAfterIssuer(XmlElement target, XmlNode signature)
    {
        foreach (XmlNode child in target.ChildNodes)
        {
            if (!XmlUtil.Same(child, XmlUtil.NsSaml, "Issuer")) continue;
            target.InsertAfter(signature, child);
            return;
        }
        target.PrependChild(signature);
    }
}
