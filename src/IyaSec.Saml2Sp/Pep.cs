// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.Saml;

/// <summary>
/// Wires <c>IyaSec.IyaPep</c> into this service provider. The PEP knows no SAML.
/// Thumbprints are <c>SigningKey.PemThumbprint</c> only. The members that
/// touch the PEP are compiled only with it (<c>-p:IyaPep=true</c>, as the
/// Rust crate's <c>pep</c> feature); the Shared Signals client identity and
/// the section's paths are read either way.
/// </summary>
public static class EmbeddedPep
{
    static readonly string[] AmrAttributes =
    {
        "amr",
        "http://schemas.microsoft.com/claims/authnmethodsreferences",
    };

    public static Dictionary<string, object?>? Section(IReadOnlyDictionary<string, object?> config, string? baseDir, string? idpCaPem)
    {
        if (!config.ContainsKey("pep") || config["pep"] == null) return null;
        if (config["pep"] is not Dictionary<string, object?> raw)
            throw new SamlException("config", "pep must be an object");
        var mapped = new Dictionary<string, object?>(raw);
        if (mapped.TryGetValue("assertionKey", out var keyRaw) && keyRaw is string key)
        {
            var expanded = ExpandPlain(key);
            if (expanded.Length > 0 && !Path.IsPathRooted(expanded))
            {
                var root = baseDir ?? "";
                mapped["assertionKey"] = Path.GetFullPath(Path.Combine(root, expanded));
            }
            else mapped["assertionKey"] = expanded;
        }
        if (!mapped.ContainsKey("signals"))
        {
            var receiver = config.TryGetValue("ssf", out var ssf) && ssf is Dictionary<string, object?>
                && !(config.TryGetValue("signals", out var signals) && signals is false);
            mapped["signals"] = receiver;
        }
        if (!mapped.ContainsKey("tlsCa") && !string.IsNullOrEmpty(idpCaPem))
            mapped["tlsCa"] = idpCaPem;
        return mapped;
    }

#if IYA_PEP
    public static Pep Build(IReadOnlyDictionary<string, object?> section, string? idpEntityId, string? entityId, string? spKeyPem, string? ssfClientKeyPem)
    {
        PepConfig config;
        try
        {
            config = PepConfig.FromJson(JsonMaps.Stringify(section), idpEntityId ?? "", entityId ?? "");
        }
        catch (Exception ex)
        {
            var detail = DetailOf(ex);
            if (!section.ContainsKey("pdpUrl") && detail.StartsWith("pep.pdpUrl", StringComparison.Ordinal))
                detail += ": the identity provider's entityID is not iya-sts's URL, so name the service in pep.pdpUrl";
            throw new SamlException("config", detail, ex);
        }
        Pep pep;
        try
        {
            pep = Pep.Create(config);
        }
        catch (Exception ex)
        {
            throw new SamlException("config", DetailOf(ex), ex);
        }
        var thumb = pep.KeyThumbprint();
        if (SameThumbprint(spKeyPem, thumb))
            throw new SamlException("config", "pep.assertionKey is the service provider's privateKey (its signing, decryption and TLS client key); the PEP needs a key of its own");
        if (!string.IsNullOrEmpty(ssfClientKeyPem) && SameThumbprint(ssfClientKeyPem, thumb))
            throw new SamlException("config", "pep.assertionKey is ssf.clientKey (the Shared Signals receiver's TLS client key); the PEP needs a key of its own");
        return pep;
    }

    public static bool WantsEvents(Pep pep)
    {
        var config = pep.Config();
        return config.Mode.AsString().EndsWith("local", StringComparison.Ordinal) || config.PermitCacheMs > 0;
    }

    public static bool SameThumbprint(string? pem, string? thumbprint)
    {
        if (string.IsNullOrEmpty(pem) || string.IsNullOrEmpty(thumbprint)) return false;
        var package = SigningKey.PemThumbprint(pem);
        return package != null && package == thumbprint;
    }

    public static Subject SubjectOf(SamlLogin login)
    {
        var subjectId = login.Username();
        if (string.IsNullOrEmpty(subjectId)) subjectId = login.NameId ?? "";
        var properties = JNode.Object();
        foreach (var name in login.Attributes.Keys.OrderBy(key => key, StringComparer.Ordinal))
            properties.Set(name, OneOrMany(login.Attributes[name]));
        foreach (var name in login.Attributes.Keys.OrderBy(key => key, StringComparer.Ordinal))
        {
            if (!login.AttributeFriendlyNames.TryGetValue(name, out var label) || string.IsNullOrEmpty(label)) continue;
            if (properties.Get(label) != null) continue;
            properties.Set(label, OneOrMany(login.Attributes[name]));
        }
        foreach (var name in AmrAttributes)
        {
            if (!login.Attributes.TryGetValue(name, out var values)) continue;
            var amr = JNode.Array();
            foreach (var value in values) amr.Items.Add(JNode.FromString(value));
            properties.Set("amr", amr);
            break;
        }
        if (!string.IsNullOrEmpty(login.AuthnContextClassRef))
            properties.Set("acr", JNode.FromString(login.AuthnContextClassRef));
        if (login.AuthnInstant > DateTimeOffset.UnixEpoch)
            properties.Set("auth_time", JNode.FromInt(login.AuthnInstant.ToUnixTimeSeconds()));
        return Subject.User(subjectId, properties);
    }

    public static int HttpStatus(Decision decision) => decision.IsPermit ? 200 : 403;

    public static Dictionary<string, object?> StatusMap(Pep pep)
    {
        try
        {
            var status = pep.Status();
            return new Dictionary<string, object?>
            {
                ["name"] = status.Name,
                ["mode"] = status.Mode.AsString(),
                ["application"] = status.Application,
                ["registered"] = status.Registered,
                ["running"] = status.Running,
                ["holdsPolicy"] = status.HoldsPolicy,
                ["policyCount"] = status.PolicyCount,
                ["syncToken"] = status.SyncToken,
                ["eventStream"] = status.EventStream.AsString(),
                ["eventsReceived"] = status.EventsReceived,
                ["eventsIgnored"] = status.EventsIgnored,
                ["decisions"] = status.Decisions,
                ["allowed"] = status.Allowed,
                ["refused"] = status.Refused,
                ["unavailable"] = status.Unavailable,
                ["undischargeable"] = status.Undischargeable,
                ["recordsQueued"] = status.RecordsQueued,
                ["recordsShipped"] = status.RecordsShipped,
                ["recordsDropped"] = status.RecordsDropped,
                ["lastError"] = status.LastError,
                ["keyThumbprint"] = status.KeyThumbprint,
                ["pdpUrl"] = status.PdpUrl,
                ["protocolVersion"] = status.ProtocolVersion,
                ["catalogueToken"] = status.CatalogueToken,
                ["catalogueSubjectProperties"] = status.CatalogueSubjectProperties,
                ["pulls"] = status.Pulls,
                ["pullsChanged"] = status.PullsChanged,
                ["pullFailures"] = status.PullFailures,
                ["heartbeats"] = status.Heartbeats,
                ["heartbeatFailures"] = status.HeartbeatFailures,
                ["registrations"] = status.Registrations,
                ["permitCacheEntries"] = status.PermitCacheEntries,
                ["permitCacheHits"] = status.PermitCacheHits,
                ["meanDecisionMicros"] = status.MeanDecisionMicros,
                ["maxDecisionMicros"] = status.MaxDecisionMicros,
                ["uptimeMs"] = status.Uptime,
                ["sincePolicyUpdateMs"] = status.SincePolicyUpdate,
                ["sinceLastPullMs"] = status.SinceLastPull,
                ["untilNextPullMs"] = status.UntilNextPull,
                ["sinceLastHeartbeatMs"] = status.SinceLastHeartbeat,
                ["untilNextHeartbeatMs"] = status.UntilNextHeartbeat,
                ["sinceLastEventMs"] = status.SinceLastEvent,
            };
        }
        catch (Exception)
        {
            return new Dictionary<string, object?> { ["error"] = "status could not be read" };
        }
    }

    public static JNode NodeOf(object? value)
    {
        switch (value)
        {
            case null:
                return JNode.Null();
            case bool flag:
                return JNode.FromBool(flag);
            case string text:
                return JNode.FromString(text);
            case byte or sbyte or short or ushort or int or uint or long or ulong:
                return JNode.FromInt(Convert.ToInt64(value, System.Globalization.CultureInfo.InvariantCulture));
            case float or double or decimal:
                return JNode.FromFloat(Convert.ToDouble(value, System.Globalization.CultureInfo.InvariantCulture));
            case JNode node:
                return node;
            case Dictionary<string, object?> map:
                var obj = JNode.Object();
                foreach (var pair in map) obj.Set(pair.Key, NodeOf(pair.Value));
                return obj;
            case System.Collections.IEnumerable list:
                var array = JNode.Array();
                foreach (var item in list) array.Items.Add(NodeOf(item));
                return array;
            default:
                return JNode.FromString(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    public static bool SameJson(JNode node, object? expected)
    {
        using var left = System.Text.Json.JsonDocument.Parse(node.Dump());
        using var right = System.Text.Json.JsonDocument.Parse(JsonMaps.Stringify(expected ?? new Dictionary<string, object?>()));
        return SameElement(left.RootElement, right.RootElement);
    }

#endif

    internal static (string Cert, string Key)? SsfClient(object? ssf, string baseDir)
    {
        if (ssf is not Dictionary<string, object?> block) return null;
        var cert = SsfText(block, "clientCertificate");
        var key = SsfText(block, "clientKey");
        if (cert == null && key == null) return null;
        if (cert == null || key == null)
            throw new SamlException("config", "ssf.clientCertificate and ssf.clientKey go together: give both, or neither to use the SP key pair");
        var certPem = Material(cert, baseDir, "ssf.clientCertificate");
        var keyPem = Material(key, baseDir, "ssf.clientKey");
        RequireTlsClientIdentity(certPem, keyPem);
        return (certPem, keyPem);
    }

    static string? SsfText(Dictionary<string, object?> block, string name)
    {
        if (!block.TryGetValue(name, out var value) || value == null) return null;
        if (value is not string text)
            throw new SamlException("config", "ssf." + name + " must be a PEM, a file path or a placeholder");
        text = text.Trim();
        return text.Length == 0 ? null : text;
    }

    static void RequireTlsClientIdentity(string certPem, string keyPem)
    {
        try
        {
            using var certificate = X509Certificate2.CreateFromPem(certPem);
            if (certificate == null) throw new InvalidOperationException("no certificate");
            if (!keyPem.Contains("BEGIN PRIVATE KEY", StringComparison.Ordinal))
                throw new InvalidOperationException("the key is not PKCS#8");
            var parsed = false;
            try
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(keyPem);
                parsed = true;
            }
            catch (Exception)
            {
                parsed = false;
            }
            if (!parsed)
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(keyPem);
            }
        }
        catch (SamlException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new SamlException("config", "ssf.clientCertificate and ssf.clientKey are not a usable TLS client identity: " + ex.Message, ex);
        }
    }

    static string Material(string value, string baseDir, string what)
    {
        value = ExpandPlain(value);
        if (value.Contains("-----BEGIN ", StringComparison.Ordinal)) return value;
        var path = Path.IsPathRooted(value) ? value : Path.Combine(baseDir, value);
        path = Path.GetFullPath(path);
        try
        {
            return File.ReadAllText(path);
        }
        catch (Exception ex)
        {
            throw new SamlException("config", what + " is neither a PEM nor a readable file (" + path + ")", ex);
        }
    }

    static string ExpandPlain(string value)
    {
        var seen = 0;
        while (value.StartsWith("env:", StringComparison.Ordinal) || value.StartsWith("file:", StringComparison.Ordinal))
        {
            seen++;
            if (seen > 4) throw new SamlException("config", "the placeholder " + value + " is nested too deeply");
            if (value.StartsWith("env:", StringComparison.Ordinal))
            {
                var name = value[4..];
                var got = Environment.GetEnvironmentVariable(name);
                if (name.Length == 0 || got == null)
                    throw new SamlException("config", "environment variable " + (name.Length == 0 ? value : name) + " is not set");
                value = got;
                continue;
            }
            value = value[5..];
        }
        return value;
    }

#if IYA_PEP
    static JNode OneOrMany(List<string>? values)
    {
        if (values == null || values.Count == 0) return JNode.Array();
        if (values.Count == 1) return JNode.FromString(values[0]);
        var array = JNode.Array();
        foreach (var value in values) array.Items.Add(JNode.FromString(value));
        return array;
    }

    static string DetailOf(Exception ex) =>
        ex is PepException pep && pep.Detail.Length > 0 ? pep.Detail : ex.Message;

    static bool SameElement(System.Text.Json.JsonElement left, System.Text.Json.JsonElement right)
    {
        if (left.ValueKind == System.Text.Json.JsonValueKind.Number && right.ValueKind == System.Text.Json.JsonValueKind.Number)
            return left.GetDecimal() == right.GetDecimal();
        if (left.ValueKind != right.ValueKind) return false;
        switch (left.ValueKind)
        {
            case System.Text.Json.JsonValueKind.Object:
                var keys = left.EnumerateObject().Select(item => item.Name).ToHashSet();
                if (!keys.SetEquals(right.EnumerateObject().Select(item => item.Name))) return false;
                foreach (var key in keys)
                    if (!SameElement(left.GetProperty(key), right.GetProperty(key))) return false;
                return true;
            case System.Text.Json.JsonValueKind.Array:
                var a = left.EnumerateArray().ToList();
                var b = right.EnumerateArray().ToList();
                if (a.Count != b.Count) return false;
                for (var i = 0; i < a.Count; i++)
                    if (!SameElement(a[i], b[i])) return false;
                return true;
            default:
                return left.GetRawText() == right.GetRawText();
        }
    }
#endif
}
