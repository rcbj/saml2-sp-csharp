// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;

namespace IyaSec.Saml;

public static class Jws
{
    public static (Dictionary<string, object?> Header, Dictionary<string, object?> Payload) VerifyCompact(string token, IReadOnlyList<Dictionary<string, object?>> keys)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) throw new SamlException("signature", "the SET is not a compact JWS");
        var headerRaw = Decode(parts[0], "header");
        var payloadRaw = Decode(parts[1], "payload");
        object? header;
        object? payload;
        try
        {
            header = JsonMaps.Parse(Encoding.UTF8.GetString(headerRaw));
            payload = JsonMaps.Parse(Encoding.UTF8.GetString(payloadRaw));
        }
        catch (SamlException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new SamlException("signature", "the SET's header or payload is not JSON", ex);
        }
        if (header is not Dictionary<string, object?> headerObj || payload is not Dictionary<string, object?> payloadObj)
            throw new SamlException("signature", "the SET's header or payload is not a JSON object");
        // A date the token library cannot read would fail the signature check
        // and send the receiver to fetch the keys again: refused here instead,
        // as a malformed SET.
        foreach (var claim in new[] { "iat", "nbf", "exp" })
        {
            if (payloadObj.TryGetValue(claim, out var date) && !ReadableDate(date))
                throw new SamlException("validation", "the SET's " + claim + " is a number this receiver cannot read");
        }
        var alg = headerObj.TryGetValue("alg", out var algRaw) && algRaw is string algText ? algText : "";
        var kty = SignatureAlgorithms.JwsKeyType(alg);
        if (kty == null)
        {
            var shown = alg.Length == 0 ? "(no alg)" : alg;
            throw new SamlException("signature", "the SET is signed with " + shown + ", which this receiver does not verify (" + string.Join(", ", SignatureAlgorithms.Jws) + ")");
        }
        if (headerObj.ContainsKey("crit"))
            throw new SamlException("signature", "the SET's header has a crit member this receiver does not understand");
        var kid = headerObj.TryGetValue("kid", out var kidRaw) && kidRaw is string kidText ? kidText : "";
        var candidates = new List<Dictionary<string, object?>>();
        foreach (var key in keys)
        {
            if (kid.Length > 0 && Text(key, "kid") != kid) continue;
            if (Text(key, "kty") != kty) continue;
            var use = Text(key, "use");
            if (use.Length > 0 && use != "sig") continue;
            var keyAlg = Text(key, "alg");
            if (keyAlg.Length > 0 && keyAlg != alg) continue;
            candidates.Add(key);
        }
        if (candidates.Count == 0)
        {
            var which = kid.Length == 0 ? "" : " with kid " + kid;
            throw new SamlException("signature", "the transmitter publishes no " + kty + " signing key" + which);
        }
        var signature = Decode(parts[2], "signature");
        // The key rules stay here, above both providers; JsonWebTokenHandler then parses and
        // verifies the token with the keys that pass them (JoseProviders, AlgorithmTable).
        var fitting = candidates
            .Select(jwk => (Func<string, string?>)(name => Text(jwk, name)))
            .Where(member => SignatureAlgorithms.JwkFits(alg, member, signature))
            .ToList();
        if (JoseProviders.VerifyCompact(token, alg, fitting) >= 0) return (headerObj, payloadObj);
        throw new SamlException("signature", "the SET's signature does not verify against the transmitter's keys");
    }

    // A JSON number the token library reads as a date: an integer, or a
    // fraction within the range of a 64-bit integer. Any other type is left
    // to the claim checks.
    static bool ReadableDate(object? value) => value switch
    {
        double fraction => double.IsFinite(fraction) && fraction > -9.2e18 && fraction < 9.2e18,
        float or decimal => false,
        _ => true,
    };

    /// <summary>Strict base64url (RFC 7515 section 2): the URL-safe alphabet, no padding, and zero unused bits.</summary>
    static byte[] Decode(string value, string what) =>
        SignatureAlgorithms.B64Url(value) ?? throw new SamlException("signature", "the SET's " + what + " is not base64url");

    static string Text(Dictionary<string, object?> obj, string key) =>
        obj.TryGetValue(key, out var value) && value is string text ? text : "";
}
