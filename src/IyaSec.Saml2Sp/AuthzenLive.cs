// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The live AuthZEN phase drives the embedded PEP: built with -p:IyaPep=true.
#if IYA_PEP

using IyaSec.IyaPep;

namespace IyaSec.Saml;

/// <summary>
/// One AuthZEN phase: central and local must agree with each other and the table.
/// <c>saml2-sp authzen-phase</c> runs this inside the demo image. <c>AUTHZEN_LIVE</c>
/// names the settings. It does not start iya-sts.
/// </summary>
public static class AuthzenLive
{
    public const string SessionId = "L-authzen";

    public static int Run()
    {
        var path = Environment.GetEnvironmentVariable("AUTHZEN_LIVE");
        if (string.IsNullOrEmpty(path))
        {
            Console.Error.WriteLine("AUTHZEN_LIVE is not set");
            return 1;
        }
        try
        {
            return RunFile(path);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    static int RunFile(string path)
    {
        var settings = Obj(JsonMaps.Parse(File.ReadAllText(path)));
        var phase = Text(settings, "phase");
        var table = Obj(JsonMaps.Parse(File.ReadAllText(CasesPath())));
        var saml = Obj(settings["saml"]);
        var peps = Obj(settings["peps"]);
        var providers = new Dictionary<string, ServiceProvider>();
        Dictionary<string, object?>? result = null;
        try
        {
            foreach (var pair in peps)
            {
                if (pair.Value is not Dictionary<string, object?> pep) continue;
                providers[pair.Key] = Provider(saml, pep, pair.Key);
            }
            if (providers.TryGetValue("local", out var local) && local.Pep != null)
            {
                var deadline = DateTime.UtcNow.AddSeconds(30);
                while (DateTime.UtcNow < deadline && !local.Pep.Status().HoldsPolicy)
                    Thread.Sleep(200);
                if (!local.Pep.Status().HoldsPolicy)
                    throw new InvalidOperationException("the local PEP did not hold a policy");
            }
            var mismatches = new List<object?>();
            var run = 0;
            var equalPair = 0;
            var equalExpected = 0;
            foreach (var raw in ListOf(table.TryGetValue("cases", out var cases) ? cases : null))
            {
                var one = Obj(raw);
                var casePhase = one.TryGetValue("phase", out var named) && named is string text && text.Length > 0 ? text : "root";
                if (casePhase != phase) continue;
                run++;
                var answers = new Dictionary<string, Decision>();
                foreach (var pair in providers) answers[pair.Key] = Ask(pair.Value, table, one);
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var decision in answers.Values) names.Add(decision.Kind.ToString());
                var pairAgrees = names.Count == 1;
                if (pairAgrees) equalPair++;
                var expect = one.TryGetValue("expect", out var wanted) && wanted is Dictionary<string, object?> map
                    ? map : new Dictionary<string, object?>();
                var matches = true;
                foreach (var decision in answers.Values)
                    if (!Expected(decision, expect)) matches = false;
                var defect = one.TryGetValue("knownLocalDefect", out var defectRaw) && defectRaw is not null and not false;
                if (defect && matches)
                {
                    mismatches.Add(new Dictionary<string, object?>
                    {
                        ["case"] = Text(one, "name"),
                        ["phase"] = phase,
                        ["detail"] = "local now answers as expected; remove knownLocalDefect",
                    });
                }
                else if (!defect && (!pairAgrees || !matches))
                {
                    var why = new Dictionary<string, object?>();
                    foreach (var pair in answers) why[pair.Key] = pair.Value.Why;
                    mismatches.Add(new Dictionary<string, object?>
                    {
                        ["case"] = Text(one, "name"),
                        ["phase"] = phase,
                        ["central"] = answers.TryGetValue("central", out var central) ? central.Kind.ToString() : null,
                        ["local"] = answers.TryGetValue("local", out var held) ? held.Kind.ToString() : null,
                        ["expected"] = expect.TryGetValue("decision", out var kind) ? kind : null,
                        ["why"] = why,
                    });
                }
                else if (matches) equalExpected++;
            }
            result = new Dictionary<string, object?>
            {
                ["phase"] = phase,
                ["casesRun"] = run,
                ["centralEqualsLocal"] = equalPair,
                ["equalExpected"] = equalExpected,
                ["mismatches"] = mismatches,
            };
        }
        finally
        {
            foreach (var provider in providers.Values)
            {
                try { provider.Pep?.Stop(); }
                catch (Exception) { }
                try { provider.Pep?.Close(); }
                catch (Exception) { }
            }
        }
        if (result == null) throw new InvalidOperationException("the phase produced no result");
        var encoded = JsonMaps.Stringify(result);
        var outPath = Text(settings, "out");
        if (outPath.Length > 0)
        {
            var dir = Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(outPath, encoded + "\n");
        }
        Console.WriteLine(encoded);
        var failed = result["mismatches"] is List<object?> found && found.Count > 0;
        return failed ? 1 : 0;
    }

    static ServiceProvider Provider(Dictionary<string, object?> saml, Dictionary<string, object?> pep, string mode)
    {
        var config = new Dictionary<string, object?>(saml)
        {
            ["pep"] = new Dictionary<string, object?>
            {
                ["name"] = Text(pep, "name"),
                ["mode"] = mode,
                ["assertionKey"] = Text(pep, "assertionKey"),
                ["pollIntervalMs"] = 1000,
                ["heartbeatIntervalMs"] = 60000,
                ["decisionRecords"] = false,
            },
        };
        return ServiceProvider.Create(config, Directory.GetCurrentDirectory(), null);
    }

    static Decision Ask(ServiceProvider provider, Dictionary<string, object?> table, Dictionary<string, object?> one)
    {
        var login = CaseLogin(table, one);
        var access = CaseAccess(one.TryGetValue("access", out var spec) && spec is Dictionary<string, object?> map
            ? map : new Dictionary<string, object?>());
        if (one.TryGetValue("session", out var session) && session is string kind)
        {
            var index = new MemorySessionIndex();
            if (kind == "tracked")
                index.Add(MemorySessionIndex.TrackedFrom(SessionId, login, null, null));
            return provider.DecideSession(index, SessionId, login, access);
        }
        return provider.Decide(login, access);
    }

    static SamlLogin CaseLogin(Dictionary<string, object?> table, Dictionary<string, object?> one)
    {
        var logins = Obj(table["logins"]);
        var basis = Obj(logins[Text(one, "login")]);
        var friendly = Friendly(basis.TryGetValue("friendlyNames", out var names) ? names : null);
        if (one.TryGetValue("friendlyNames", out var extra) && extra is Dictionary<string, object?> more)
            foreach (var pair in Friendly(more)) friendly[pair.Key] = pair.Value;
        string acr;
        if (one.ContainsKey("acr")) acr = one["acr"] is string text ? text : "";
        else acr = basis.TryGetValue("acr", out var stored) && stored is string storedText ? storedText : "";
        return new SamlLogin
        {
            NameId = basis.TryGetValue("nameId", out var name) && name is string nameText ? nameText : "",
            NameIdFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            SessionIndex = "IDP-AZN",
            AuthnInstant = DateTimeOffset.FromUnixTimeSeconds(1_760_000_000),
            AuthnContextClassRef = acr,
            Attributes = MergeAttributes(basis.TryGetValue("attributes", out var attributes) ? attributes : null,
                one.TryGetValue("attributes", out var added) ? added : null),
            AttributeFriendlyNames = friendly,
            Issuer = "",
        };
    }

    static Access CaseAccess(Dictionary<string, object?> spec)
    {
        var access = Access.Of(Text(spec, "action"), Text(spec, "type"), Text(spec, "id"));
        access.ResourceProperties = EmbeddedPep.NodeOf(MapOrEmpty(spec, "resource"));
        access.ActionProperties = EmbeddedPep.NodeOf(MapOrEmpty(spec, "actionProperties"));
        access.Context = EmbeddedPep.NodeOf(MapOrEmpty(spec, "context"));
        return access;
    }

    static object MapOrEmpty(Dictionary<string, object?> spec, string key) =>
        spec.TryGetValue(key, out var value) && value is Dictionary<string, object?> map ? map : new Dictionary<string, object?>();

    static bool Expected(Decision decision, Dictionary<string, object?> expect)
    {
        var wanted = expect.TryGetValue("decision", out var kind) && kind is string text ? text : "";
        if (decision.Kind.ToString() != wanted) return false;
        if (wanted != "Permit") return true;
        var wantedObligations = expect.TryGetValue("obligations", out var raw) && raw is List<object?> list ? list : new List<object?>();
        if (decision.Obligations.Count != wantedObligations.Count) return false;
        for (var i = 0; i < wantedObligations.Count; i++)
        {
            if (wantedObligations[i] is not Dictionary<string, object?> spec) return false;
            var item = decision.Obligations[i];
            var type = spec.TryGetValue("type", out var typeRaw) && typeRaw is string typeText ? typeText : "";
            if (item.Kind != type) return false;
            var props = spec.TryGetValue("properties", out var propsRaw) && propsRaw != null ? propsRaw : new Dictionary<string, object?>();
            if (!EmbeddedPep.SameJson(item.Properties, props)) return false;
        }
        return true;
    }

    static Dictionary<string, List<string>> MergeAttributes(object? basis, object? extra)
    {
        var output = new Dictionary<string, List<string>>();
        if (basis is Dictionary<string, object?> map)
            foreach (var pair in map) output[pair.Key] = Strings(pair.Value);
        if (extra is not Dictionary<string, object?> added) return output;
        foreach (var pair in added)
        {
            if (pair.Value == null) output.Remove(pair.Key);
            else output[pair.Key] = Strings(pair.Value);
        }
        return output;
    }

    static Dictionary<string, string> Friendly(object? raw)
    {
        var found = new Dictionary<string, string>();
        if (raw is not Dictionary<string, object?> map) return found;
        foreach (var pair in map)
            if (pair.Value is string text) found[pair.Key] = text;
        return found;
    }

    static List<string> Strings(object? value)
    {
        if (value is string text) return new List<string> { text };
        if (value is List<object?> list)
        {
            var found = new List<string>();
            foreach (var item in list)
                if (item is string itemText) found.Add(itemText);
                else if (item != null) found.Add(Convert.ToString(item, System.Globalization.CultureInfo.InvariantCulture) ?? "");
            return found;
        }
        if (value == null) return new List<string>();
        return new List<string> { Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? "" };
    }

    static string CasesPath()
    {
        var seen = new List<string>();
        void Add(string path)
        {
            if (path.Length > 0) seen.Add(path);
        }
        var dir = Directory.GetCurrentDirectory();
        for (var i = 0; i < 8 && !string.IsNullOrEmpty(dir); i++)
        {
            Add(Path.Combine(dir, "src", "authzen", "cases.json"));
            var parent = Path.GetDirectoryName(dir);
            if (string.IsNullOrEmpty(parent) || parent == dir) break;
            dir = parent;
        }
        dir = AppContext.BaseDirectory;
        for (var i = 0; i < 8 && !string.IsNullOrEmpty(dir); i++)
        {
            Add(Path.Combine(dir, "src", "authzen", "cases.json"));
            var parent = Path.GetDirectoryName(dir);
            if (string.IsNullOrEmpty(parent) || parent == dir) break;
            dir = parent;
        }
        Add("/app/src/authzen/cases.json");
        foreach (var path in seen)
            if (File.Exists(path)) return path;
        throw new InvalidOperationException("src/authzen/cases.json was not found");
    }

    static Dictionary<string, object?> Obj(object? value) =>
        value as Dictionary<string, object?> ?? throw new InvalidOperationException("expected an object");

    static List<object?> ListOf(object? value) => value as List<object?> ?? new List<object?>();

    static string Text(Dictionary<string, object?> map, string key) =>
        map.TryGetValue(key, out var value) && value is string text ? text : "";
}
#endif
