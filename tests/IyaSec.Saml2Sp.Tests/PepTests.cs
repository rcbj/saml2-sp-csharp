// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using IyaSec.IyaPep;
using IyaSec.Saml;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// The embedded PEP's SAML wiring. Nothing here starts iya-sts.
/// The stub PDP and the AuthZEN table use IyaSec.IyaPep. They do not skip.
/// </summary>
public class PepTests
{
    const string ReadOnlyPolicy =
        "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" " +
        "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\">" +
        "<Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">" +
        "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue>" +
        "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" " +
        "AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" " +
        "DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/>" +
        "</Match></AllOf></AnyOf></Target></Rule></Policy>";

    const string SessionId = "L-authzen";

    [Fact]
    public void Username_prefers_the_first_attribute_then_falls_through()
    {
        var login = new SamlLogin();
        Assert.Null(login.Username());
        login.Attributes["uid"] = new List<string> { "" };
        login.Attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"] = new List<string> { "adfs" };
        Assert.Equal("adfs", login.Username());
        login.Attributes["preferred_username"] = new List<string> { "preferred" };
        Assert.Equal("preferred", login.Username());
        login.Attributes["username"] = new List<string> { "real" };
        Assert.Equal("real", login.Username());
        login.Attributes["urn:oid:0.9.2342.19200300.100.1.1"] = new List<string> { "ldap" };
        Assert.Equal("real", login.Username());
    }

    [Fact]
    public void Http_status_is_200_only_for_a_permit()
    {
        var permit = Decision.Permit(null, null);
        var denied = Decision.Deny("no");
        Assert.Equal(200, EmbeddedPep.HttpStatus(permit));
        Assert.True(permit.IsPermit);
        Assert.Equal(200, permit.HttpStatus);
        Assert.Equal(403, EmbeddedPep.HttpStatus(denied));
        Assert.Equal(403, denied.HttpStatus);
        Assert.False(denied.IsPermit);
        Assert.Equal(403, EmbeddedPep.HttpStatus(Decision.Unavailable("down")));
        Assert.Equal(403, Decision.Unavailable("down").HttpStatus);
    }

    [Fact]
    public void Pep_section_defaults_do_not_build_a_pep()
    {
        var dir = NewDir();
        try
        {
            var ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
            var config = World.TestConfig(new Dictionary<string, object?>
            {
                ["idpCa"] = ca,
                ["ssf"] = new Dictionary<string, object?> { ["transmitter"] = "https://idp.test" },
                ["pep"] = new Dictionary<string, object?>
                {
                    ["name"] = "pep-test",
                    ["assertionKey"] = "generated/pep-key.pem",
                },
            });
            var resolved = ConfigFile.Resolve(config, dir);
            Assert.NotNull(resolved.Pep);
            Assert.Equal(true, resolved.Pep!["signals"]);
            Assert.Equal(ca, resolved.Pep["tlsCa"]);
            Assert.EndsWith("/generated/pep-key.pem", resolved.Pep["assertionKey"] as string);
            config["signals"] = false;
            Assert.Equal(false, ConfigFile.Resolve(config, dir).Pep!["signals"]);
            config.Remove("pep");
            Assert.Null(ConfigFile.Resolve(config, dir).Pep);
            config["pep"] = "no";
            var ex = Assert.Throws<SamlException>(() => ConfigFile.Resolve(config, dir));
            Assert.Equal("config", ex.Code);
            Assert.Contains("pep must be an object", ex.Message);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Ssf_client_certificate_and_key_go_together()
    {
        var missing = World.TestConfig(new Dictionary<string, object?>
        {
            ["ssf"] = new Dictionary<string, object?>
            {
                ["transmitter"] = "https://idp.test",
                ["clientKey"] = World.Sp.PrivateKeyPem,
            },
        });
        var alone = Assert.Throws<SamlException>(() => ConfigFile.Resolve(missing, ""));
        Assert.Contains("go together", alone.Message);
        var both = World.TestConfig(new Dictionary<string, object?>
        {
            ["ssf"] = new Dictionary<string, object?>
            {
                ["transmitter"] = "https://idp.test",
                ["clientCertificate"] = World.Sp.CertificatePem,
                ["clientKey"] = World.Sp.PrivateKeyPem,
            },
        });
        var resolved = ConfigFile.Resolve(both, "");
        Assert.Contains("PRIVATE KEY", resolved.SsfClientKey);
        Assert.Contains("CERTIFICATE", resolved.SsfClientCertificate);
    }

    [Fact]
    public void An_untracked_or_expired_session_is_denied_without_a_pep()
    {
        var provider = World.MustSp();
        Assert.Null(provider.Pep);
        var login = new SamlLogin { NameId = "alice" };
        var sessions = new MemorySessionIndex();
        var access = Access.Of("read", "order", "42");
        var missing = provider.DecideSession(sessions, "sid", login, access);
        Assert.Equal(403, EmbeddedPep.HttpStatus(missing));
        Assert.Equal("no signed-in session", missing.Why);
        sessions.Add(new SessionRecord { LocalId = "sid", Person = "alice", ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-5) });
        var expired = provider.DecideSession(sessions, "sid", login, access);
        Assert.Equal("no signed-in session", expired.Why);
        sessions.Add(new SessionRecord { LocalId = "live", Person = "alice" });
        var open = provider.DecideSession(sessions, "live", login, access);
        Assert.Equal(403, EmbeddedPep.HttpStatus(open));
        Assert.Equal("no pep section is configured", open.Why);
        Assert.False(open.IsPermit);
    }

    [Fact]
    public void Add_subjects_defaults_on_and_the_application_is_kept()
    {
        Assert.True(SignalsReceiver.AddSubjectsSetting(null));
        Assert.True(SignalsReceiver.AddSubjectsSetting(new Dictionary<string, object?>()));
        Assert.True(SignalsReceiver.AddSubjectsSetting(new Dictionary<string, object?> { ["addSubjects"] = null }));
        Assert.False(SignalsReceiver.AddSubjectsSetting(new Dictionary<string, object?> { ["addSubjects"] = false }));
        var bad = Assert.Throws<SamlException>(() =>
            SignalsReceiver.AddSubjectsSetting(new Dictionary<string, object?> { ["addSubjects"] = "yes" }));
        Assert.Contains("ssf.addSubjects must be true or false", bad.Message);

        var dir = NewDir();
        try
        {
            var key = EcKey(dir, "add.pem");
            var section = "{\"name\":\"pep-add\",\"mode\":\"local\",\"assertionKey\":" + JsonMaps.Stringify(key) +
                          ",\"pdpUrl\":\"https://idp.test/saml2\"}";
            var pep = Pep.Create(PepConfig.FromJson(section, "https://idp.test/saml2", "https://sp.test/app"));
            var receiver = SignalsReceiver.Create(new ReceiverOptions
            {
                Transmitter = "https://idp.test/ssf",
                OnEndSessions = (_, _) => null,
            });
            receiver.UsePep(pep);
            receiver.QueueApplicationSubject();
            Assert.Equal((true, "opaque", "https://sp.test/app"), receiver.SubjectCalls[0]);
            var login = new SamlLogin
            {
                Attributes = new Dictionary<string, List<string>>
                {
                    ["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = new() { "alice" },
                },
            };
            receiver.Track("sid", login, null);
            receiver.Untrack("sid");
            var opaque = receiver.SubjectCalls.Where(call => call.Kind == "opaque").ToList();
            Assert.Equal(new[] { (true, "opaque", "https://sp.test/app") }, opaque);
            Assert.Contains(receiver.SubjectCalls, call => call.Add == false && call.Kind == "iss_sub");
            pep.Close();
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void A_protected_page_is_401_without_a_sign_in()
    {
        var root = RepoRoot();
        var dll = DemoDll(root);
        Assert.True(File.Exists(dll), "the demo was not built at " + dll);
        Exception? last = null;
        for (var attempt = 0; attempt < 8; attempt++)
        {
            var port = FreePort();
            var start = new ProcessStartInfo("dotnet", "exec \"" + dll + "\"")
            {
                WorkingDirectory = root,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            start.Environment["PORT"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            using var process = Process.Start(start);
            Assert.NotNull(process);
            try
            {
                if (!WaitHealth(port, process, TimeSpan.FromSeconds(20)))
                {
                    last = new InvalidOperationException(Tail(process));
                    continue;
                }
                foreach (var path in new[] { "/attribute-protected", "/orders/42", "/pep-status" })
                {
                    var (status, body) = Get(port, path);
                    Assert.Equal(401, status);
                    if (path == "/pep-status") Assert.Contains("signedIn", body);
                    else Assert.Contains("Sign in first", body);
                }
                return;
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(5000);
                }
            }
        }
        throw new Xunit.Sdk.XunitException("the demo did not answer on a free port: " + last?.Message);
    }

    [Fact]
    public void Subject_id_is_the_username_else_the_name_id()
    {
        var login = new SamlLogin
        {
            NameId = "transient-handle",
            Attributes = new Dictionary<string, List<string>>
            {
                ["mail"] = new() { "a@b.test" },
                ["amr"] = new() { "pwd" },
            },
            AttributeFriendlyNames = new Dictionary<string, string> { ["mail"] = "email" },
            AuthnContextClassRef = "urn:example:acr",
            AuthnInstant = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
        };
        var subject = EmbeddedPep.SubjectOf(login);
        Assert.Equal("transient-handle", subject.Id);
        Assert.Equal("a@b.test", subject.Properties.Get("mail")!.Text);
        Assert.Equal("a@b.test", subject.Properties.Get("email")!.Text);
        Assert.Equal("urn:example:acr", subject.Properties.Get("acr")!.Text);
        Assert.Equal(1_700_000_000, (long)subject.Properties.Get("auth_time")!.Int);
        Assert.Equal("pwd", subject.Properties.Get("amr")!.Items[0].Text);
        login.Attributes["uid"] = new List<string> { "alice" };
        Assert.Equal("alice", EmbeddedPep.SubjectOf(login).Id);
    }

    [Fact]
    public void The_pep_key_must_differ_from_the_sp_key_and_the_receiver_key()
    {
        var dir = NewDir();
        try
        {
            var spKey = Path.Combine(dir, "sp.pem");
            File.WriteAllText(spKey, World.Sp.PrivateKeyPem);
            var section = new Dictionary<string, object?>
            {
                ["name"] = "pep-test",
                ["assertionKey"] = spKey,
                ["pdpUrl"] = "https://idp.test/saml2",
            };
            var same = Assert.Throws<SamlException>(() =>
                EmbeddedPep.Build(section, World.IdpEntity, World.SpEntity, World.Sp.PrivateKeyPem, null));
            Assert.Contains("privateKey", same.Message);
            var other = World.Other.ExportPkcs8PrivateKeyPem();
            var client = Assert.Throws<SamlException>(() =>
                EmbeddedPep.Build(section, World.IdpEntity, World.SpEntity, other, World.Sp.PrivateKeyPem));
            Assert.Contains("ssf.clientKey", client.Message);

            var pepKey = Path.Combine(dir, "pep.pem");
            File.WriteAllText(pepKey, other);
            var built = EmbeddedPep.Build(new Dictionary<string, object?>
            {
                ["name"] = "pep-test",
                ["mode"] = "local",
                ["assertionKey"] = pepKey,
                ["pdpUrl"] = "https://idp.test/saml2",
            }, World.IdpEntity, World.SpEntity, World.Sp.PrivateKeyPem, null);
            var receiver = SignalsReceiver.Create(new ReceiverOptions
            {
                Transmitter = "https://idp.test/ssf",
                OnEndSessions = (_, _) => null,
                Tls = new TlsOptions { Key = other },
            });
            receiver.UsePep(built);
            var armed = Assert.Throws<SamlException>(receiver.Start);
            Assert.Contains("receiver's TLS client key", armed.Message);
            built.Close();
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Local_mode_fails_closed_then_decides_in_process()
    {
        using var server = Pdp.Start();
        ServiceProvider? provider = null;
        var dir = NewDir();
        try
        {
            server.PoliciesUp = false;
            server.Catalogue = "{\"syncToken\":\"c1\",\"rows\":[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}],\"settings\":{\"obligationsProfile\":false}}";
            server.Policies = "{\"syncToken\":\"p1\",\"policies\":[{\"policyId\":\"orders\",\"kind\":\"Policy\",\"version\":\"1.0\",\"isRoot\":true,\"document\":" +
                              JsonMaps.Stringify(ReadOnlyPolicy) + "}]}";
            var config = World.TestConfig(new Dictionary<string, object?>
            {
                ["pep"] = new Dictionary<string, object?>
                {
                    ["name"] = "pep-local",
                    ["mode"] = "local",
                    ["pollIntervalMs"] = 1000,
                    ["heartbeatIntervalMs"] = 60000,
                    ["assertionKey"] = EcKey(dir, "local.pem"),
                    ["pdpUrl"] = server.Origin,
                },
            });
            provider = ServiceProvider.Create(config, dir, null);
            Assert.NotNull(provider.Pep);
            Assert.False(provider.Pep!.Config().Signals);
            var closed = provider.Decide(SampleLogin(), Access.Of("read", "order", "42"));
            Assert.Equal(DecisionKind.Unavailable, closed.Kind);
            server.PoliciesUp = true;
            WaitHeld(provider.Pep, 8);
            Assert.True(provider.Pep.Status().HoldsPolicy, provider.Pep.Status().LastError);
            Assert.True(provider.Decide(SampleLogin(), Access.Of("read", "order", "42")).IsPermit);
            Assert.Equal(DecisionKind.Deny, provider.Decide(SampleLogin(), Access.Of("write", "order", "42")).Kind);
            Assert.Equal(0, server.Evaluation);
            Assert.True(server.PolicyCount >= 2);
        }
        finally
        {
            try { provider?.Pep?.Stop(); } catch (Exception) { }
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void The_table_decides_as_it_says_offline()
    {
        var table = Obj(JsonMaps.Parse(File.ReadAllText(Path.Combine(AuthzenDir(), "cases.json"))));
        var cases = ListOf(table["cases"]);
        Assert.NotEmpty(cases);
        var failures = new List<string>();
        var run = 0;
        foreach (var phase in new[] { "root", "application" })
        {
            using var server = Pdp.Start();
            server.Realm = "azn";
            server.Table = table;
            server.Catalogue = JsonMaps.Stringify(CatalogueBody(table, phase));
            server.Policies = JsonMaps.Stringify(PoliciesBody(table, phase));
            ServiceProvider? provider = null;
            var dir = NewDir();
            try
            {
                var config = World.TestConfig(new Dictionary<string, object?>
                {
                    ["pep"] = new Dictionary<string, object?>
                    {
                        ["name"] = "pep-azn",
                        ["mode"] = "local",
                        ["assertionKey"] = EcKey(dir, phase + ".pem"),
                        ["pdpUrl"] = server.Origin + "/realm/azn",
                        ["heartbeatIntervalMs"] = 60000,
                        // The PEP's smallest interval: the policy is pulled once
                        // as the PEP starts, and a pull that failed is retried
                        // well within WaitHeld's wait rather than after it.
                        ["pollIntervalMs"] = 1000,
                        ["decisionRecords"] = false,
                        ["supportedObligations"] = Strings(table.TryGetValue("supportedObligations", out var obligations) ? obligations : null),
                    },
                });
                provider = ServiceProvider.Create(config, dir, null);
                WaitHeld(provider.Pep!, 20);
                Assert.True(provider.Pep!.Status().HoldsPolicy, provider.Pep.Status().LastError);
                Assert.Equal(SubjectRoots(table), provider.Pep.Status().CatalogueSubjectProperties);
                foreach (var raw in cases)
                {
                    var one = Obj(raw);
                    var casePhase = one.TryGetValue("phase", out var named) && named is string text && text.Length > 0 ? text : "root";
                    if (casePhase != phase) continue;
                    run++;
                    var decision = Ask(provider, table, one);
                    var expect = one.TryGetValue("expect", out var wanted) && wanted is Dictionary<string, object?> map
                        ? map : new Dictionary<string, object?>();
                    var matches = Expected(decision, expect);
                    if (one.TryGetValue("knownLocalDefect", out var defect) && defect is string)
                    {
                        if (matches) failures.Add(TextOf(one, "name") + ": local now answers as expected; remove knownLocalDefect");
                    }
                    else if (!matches)
                    {
                        failures.Add(TextOf(one, "name") + " [" + phase + "]: " + decision.Kind + " (" + decision.Why + "), the table says " + JsonMaps.Stringify(expect));
                    }
                }
            }
            finally
            {
                try { provider?.Pep?.Stop(); } catch (Exception) { }
                Directory.Delete(dir, true);
            }
        }
        Assert.Equal(cases.Count, run);
        Assert.True(failures.Count == 0, failures.Count + " of " + run + " cases:\n" + string.Join("\n", failures));
    }

    static SamlLogin SampleLogin() => new()
    {
        NameId = "alice",
        Attributes = new Dictionary<string, List<string>> { ["uid"] = new() { "alice" } },
    };

    static Decision Ask(ServiceProvider provider, Dictionary<string, object?> table, Dictionary<string, object?> one)
    {
        var login = CaseLogin(table, one);
        var access = CaseAccess(one.TryGetValue("access", out var spec) && spec is Dictionary<string, object?> map
            ? map : new Dictionary<string, object?>());
        if (one.TryGetValue("session", out var session) && session is string kind)
        {
            var index = new MemorySessionIndex();
            if (kind == "tracked")
            {
                index.Add(new SessionRecord
                {
                    LocalId = SessionId,
                    Person = "azn",
                    IdpSession = "IDP-AZN",
                });
            }
            return provider.DecideSession(index, SessionId, login, access);
        }
        return provider.Decide(login, access);
    }

    static SamlLogin CaseLogin(Dictionary<string, object?> table, Dictionary<string, object?> one)
    {
        var logins = Obj(table["logins"]);
        var basis = Obj(logins[TextOf(one, "login")]);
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
            Issuer = World.IdpEntity,
        };
    }

    static Access CaseAccess(Dictionary<string, object?> spec)
    {
        var access = Access.Of(TextOf(spec, "action"), TextOf(spec, "type"), TextOf(spec, "id"));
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

    static Dictionary<string, object?> CatalogueBody(Dictionary<string, object?> table, string phase) => new()
    {
        ["syncToken"] = "azn-c",
        ["realm"] = "azn",
        ["rows"] = table["catalogue"],
        ["fgaApplications"] = phase == "application" ? new List<object?> { World.SpEntity } : new List<object?>(),
        ["settings"] = new Dictionary<string, object?> { ["obligationsProfile"] = true },
    };

    static Dictionary<string, object?> PoliciesBody(Dictionary<string, object?> table, string phase)
    {
        List<object?> rows;
        string source;
        if (phase == "root")
        {
            rows = new List<object?> { PolicyRow(table, "root", true) };
            source = "root";
        }
        else
        {
            rows = new List<object?> { PolicyRow(table, "application", true), PolicyRow(table, "shared", false) };
            source = "application";
        }
        return new Dictionary<string, object?>
        {
            ["syncToken"] = "azn-" + phase,
            ["scope"] = "bound-application",
            ["source"] = source,
            ["policies"] = rows,
            ["withheld"] = new List<object?>(),
            ["note"] = "",
        };
    }

    static Dictionary<string, object?> PolicyRow(Dictionary<string, object?> table, string key, bool root)
    {
        var policies = Obj(table["policies"]);
        var policy = Obj(policies[key]);
        var file = policy.TryGetValue("xacml", out var name) && name is string text ? text : "";
        var document = File.ReadAllText(Path.Combine(AuthzenDir(), file));
        var policyId = TextOf(policy, "policyId");
        Assert.Contains(policyId, document);
        var label = policy.TryGetValue("name", out var stored) && stored is string storedName && storedName.Length > 0 ? storedName : key;
        return new Dictionary<string, object?>
        {
            ["name"] = label,
            ["policyId"] = policyId,
            ["kind"] = TextOf(policy, "kind"),
            ["version"] = "1.0",
            ["isRoot"] = root,
            ["description"] = "",
            ["document"] = document,
        };
    }

    static int SubjectRoots(Dictionary<string, object?> table)
    {
        var roots = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in ListOf(table["catalogue"]))
        {
            var row = Obj(raw);
            if (TextOf(row, "object") != "subject") continue;
            var path = TextOf(row, "property");
            var dot = path.IndexOf('.');
            roots.Add(dot < 0 ? path : path[..dot]);
        }
        return roots.Count;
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

    static void WaitHeld(Pep pep, int seconds)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            if (pep.Status().HoldsPolicy) return;
            Thread.Sleep(100);
        }
    }

    static string EcKey(string directory, string name)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var path = Path.Combine(directory, name);
        File.WriteAllText(path, ec.ExportPkcs8PrivateKeyPem());
        return path;
    }

    static string NewDir()
    {
        var path = Path.Combine(Path.GetTempPath(), "saml-pep-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(path);
        return path;
    }

    static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "scripts", "configure_iya_sts.py"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("the repository root was not found above " + AppContext.BaseDirectory);
    }

    static string AuthzenDir() => Path.Combine(RepoRoot(), "src", "authzen");

    static string DemoDll(string root)
    {
        foreach (var config in new[] { "Debug", "Release" })
        {
            var path = Path.Combine(root, "demo", "IyaSec.Saml2Sp.Demo", "bin", config, "net10.0", "IyaSec.Saml2Sp.Demo.dll");
            if (File.Exists(path)) return path;
        }
        return Path.Combine(root, "demo", "IyaSec.Saml2Sp.Demo", "bin", "Debug", "net10.0", "IyaSec.Saml2Sp.Demo.dll");
    }

    static int FreePort()
    {
        var forbidden = new HashSet<int> { 3000, 8081 };
        for (var port = 18481; port <= 18495; port++) forbidden.Add(port);
        for (var attempt = 0; attempt < 40; attempt++)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var found = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            if (!forbidden.Contains(found)) return found;
        }
        throw new Xunit.Sdk.XunitException("no free loopback port outside the reserved set");
    }

    static bool WaitHealth(int port, Process process, TimeSpan budget)
    {
        var deadline = DateTime.UtcNow + budget;
        while (DateTime.UtcNow < deadline)
        {
            if (process.HasExited) return false;
            try
            {
                var (status, body) = Get(port, "/healthz");
                if (status == 200 && body == "ok") return true;
            }
            catch (Exception)
            {
            }
            Thread.Sleep(100);
        }
        return false;
    }

    static (int Status, string Body) Get(int port, string path)
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        using var response = client.GetAsync("http://127.0.0.1:" + port + path).GetAwaiter().GetResult();
        var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        return ((int)response.StatusCode, body);
    }

    static string Tail(Process process)
    {
        var stderr = process.StandardError.ReadToEnd();
        if (stderr.Length > 500) stderr = stderr[^500..];
        return stderr;
    }

    static Dictionary<string, object?> Obj(object? value) =>
        value as Dictionary<string, object?> ?? throw new InvalidOperationException("expected an object");

    static List<object?> ListOf(object? value) => value as List<object?> ?? new List<object?>();

    static string TextOf(Dictionary<string, object?> map, string key) =>
        map.TryGetValue(key, out var value) && value is string text ? text : "";

    /// <summary>A loopback PDP. A reserved port is closed and another is tried.</summary>
    sealed class Pdp : IDisposable
    {
        readonly HttpListener _listener = new();
        readonly Thread _thread;
        readonly object _gate = new();
        int _policyCount;
        int _evaluation;
        bool _policiesUp = true;
        string _catalogue = "{}";
        string _policies = "{}";

        Pdp(int port)
        {
            _listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
            Origin = "http://127.0.0.1:" + port;
            _thread = new Thread(Serve) { IsBackground = true, Name = "saml-pdp" };
        }

        public string Origin { get; }
        public string Realm { get; set; } = "";
        public Dictionary<string, object?>? Table { get; set; }
        public bool PoliciesUp { get => _policiesUp; set => _policiesUp = value; }
        public string Catalogue { get => _catalogue; set => _catalogue = value; }
        public string Policies { get => _policies; set => _policies = value; }
        public int PolicyCount => _policyCount;
        public int Evaluation => _evaluation;

        public static Pdp Start()
        {
            Exception? last = null;
            for (var attempt = 0; attempt < 20; attempt++)
            {
                var pdp = new Pdp(FreePort());
                try
                {
                    pdp._listener.Start();
                    pdp._thread.Start();
                    return pdp;
                }
                catch (Exception ex)
                {
                    last = ex;
                    pdp.Dispose();
                }
            }
            throw new Xunit.Sdk.XunitException("the stub PDP could not bind a free port: " + last?.Message);
        }

        void Serve()
        {
            while (_listener.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = _listener.GetContext(); }
                catch (Exception) { break; }
                try { Answer(ctx); }
                catch (Exception) { try { ctx.Response.Abort(); } catch (Exception) { } }
            }
        }

        void Answer(HttpListenerContext ctx)
        {
            var raw = ReadBody(ctx.Request);
            var path = Route(ctx.Request.Url?.AbsolutePath ?? "/", Realm);
            if (path == "/xacml/pep/policies") Interlocked.Increment(ref _policyCount);
            if (path == "/access/v1/evaluation") Interlocked.Increment(ref _evaluation);
            var authorization = ctx.Request.Headers["Authorization"] ?? "";
            if (path != "/oauth2/token" && !authorization.StartsWith("DPoP ", StringComparison.Ordinal))
            {
                Send(ctx, 401, "application/json", "{\"error\":\"invalid_token\"}");
                return;
            }
            if (path == "/oauth2/token") Send(ctx, 200, "application/json", "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
            else if (path == "/xacml/pep/register") Send(ctx, 201, "application/json", "{\"registered\":true}");
            else if (path == "/xacml/pep/heartbeat") Send(ctx, 200, "application/json", "{\"acknowledged\":true,\"current\":true}");
            else if (path == "/xacml/pep/authzen-catalogue") Send(ctx, 200, "application/json", Catalogue);
            else if (path == "/xacml/pep/policies")
                Send(ctx, PoliciesUp ? 200 : 503, "application/json", PoliciesUp ? Policies : "{\"error\":\"server_error\",\"error_description\":\"not now\"}");
            else if (path == "/xacml/pip") Send(ctx, 200, "application/xml", Pip(Table, raw));
            else if (path == "/admin-api/pep-audit") Send(ctx, 200, "application/json", "{\"acknowledged\":0}");
            else if (path == "/access/v1/evaluation") Send(ctx, 200, "application/json", "{\"decision\":true}");
            else Send(ctx, 404, "application/json", "{\"error\":\"not_found\"}");
        }

        public void Dispose()
        {
            try { _listener.Stop(); } catch (Exception) { }
            try { _listener.Close(); } catch (Exception) { }
            if (_thread.IsAlive) _thread.Join(2000);
        }

        static string ReadBody(HttpListenerRequest request)
        {
            if (request.ContentLength64 <= 0) return "";
            using var reader = new StreamReader(request.InputStream, Encoding.UTF8);
            return reader.ReadToEnd();
        }

        static string Route(string path, string realm)
        {
            var prefix = realm.Length == 0 ? "" : "/realm/" + realm;
            if (prefix.Length > 0 && path.StartsWith(prefix, StringComparison.Ordinal))
                path = path[prefix.Length..];
            return path.Length == 0 ? "/" : path;
        }

        static void Send(HttpListenerContext ctx, int status, string type, string body)
        {
            var bytes = Encoding.UTF8.GetBytes(body);
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = type;
            ctx.Response.ContentLength64 = bytes.Length;
            ctx.Response.OutputStream.Write(bytes);
            ctx.Response.Close();
        }

        /// <summary>
        /// The subject id in a PIP query. A scan, not a regular expression.
        /// The query is caller-supplied XML, and a quantified pattern over it is polynomial.
        /// </summary>
        static string SubjectId(string query)
        {
            var at = query.IndexOf("subject-id\"", StringComparison.Ordinal);
            if (at < 0) return "";
            var tagEnd = query.IndexOf('>', at);
            if (tagEnd < 0) return "";
            var valueAt = query.IndexOf("<AttributeValue", tagEnd, StringComparison.Ordinal);
            if (valueAt < 0) return "";
            var openEnd = query.IndexOf('>', valueAt);
            var close = openEnd >= 0 ? query.IndexOf('<', openEnd + 1) : -1;
            if (openEnd < 0 || close < 0) return "";
            return query[(openEnd + 1)..close].Trim();
        }

        static IEnumerable<(string Category, string Attribute, string DataType)> Designators(string query)
        {
            var start = 0;
            while (true)
            {
                var at = query.IndexOf("<AttributeDesignator", start, StringComparison.Ordinal);
                if (at < 0) yield break;
                var tagEnd = query.IndexOf('>', at);
                if (tagEnd < 0) yield break;
                var tag = query[at..tagEnd];
                var category = Attr(tag, "Category", 0);
                var attribute = category == null ? null : Attr(tag, "AttributeId", category.Value.Next);
                var dataType = attribute == null ? null : Attr(tag, "DataType", attribute.Value.Next);
                if (category != null && attribute != null && dataType != null)
                    yield return (category.Value.Value, attribute.Value.Value, dataType.Value.Value);
                start = tagEnd + 1;
            }
        }

        static (string Value, int Next)? Attr(string tag, string name, int start)
        {
            var marker = name + "=\"";
            var at = tag.IndexOf(marker, start, StringComparison.Ordinal);
            if (at < 0) return null;
            var valueAt = at + marker.Length;
            var end = tag.IndexOf('"', valueAt);
            if (end < 0) return null;
            return (tag[valueAt..end], end + 1);
        }

        static string Pip(Dictionary<string, object?>? table, string query)
        {
            if (table == null) return "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"></PIPResponse>";
            var directory = table.TryGetValue("directory", out var raw) && raw is Dictionary<string, object?> map
                ? map : new Dictionary<string, object?>();
            var person = directory.TryGetValue(SubjectId(query), out var found) && found is Dictionary<string, object?> entry
                ? entry : null;
            var output = new StringBuilder("<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\">");
            foreach (var (category, attribute, dataType) in Designators(query))
            {
                if (person == null || !person.TryGetValue(attribute, out var value) || value is not string text) continue;
                output.Append("<Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"")
                    .Append(Xml(category)).Append("\"><Attribute AttributeId=\"").Append(Xml(attribute))
                    .Append("\" IncludeInResult=\"false\"><AttributeValue DataType=\"").Append(Xml(dataType))
                    .Append("\">").Append(Xml(text)).Append("</AttributeValue></Attribute></Attributes>");
            }
            output.Append("</PIPResponse>");
            return output.ToString();
        }

        static string Xml(string value) =>
            value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
    }
}
#endif
