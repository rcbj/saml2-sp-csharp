// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
#if IYA_PEP
using IyaSec.IyaPep;
#endif
using IyaSec.Saml;

// Browsers do not separate cookies by port, so two demos on one host must not share a cookie
// name: each of this demo's is named after the repository.
const string SessionCookie = "saml2_sp_csharp_sid";
const string PendingCookie = "saml2_sp_csharp_pending";
const long SessionMs = 8 * 60 * 60 * 1000;

var port = 3000;
var publicUrl = "";
var publicGiven = false;
var configPath = "";
var secret = Array.Empty<byte>();
var secureCookies = true;
var signalsOff = false;
var ssfTransmitter = "";
var ssfPollMs = 0;
SignalsReceiver? receiver = null;
var receiverState = "not configured (no ssf block in the configuration file)";
ServiceProvider? spValue = null;
Exception? spErr = null;
var spReady = false;
var spGate = new object();
DateTime? ssfWaitDeadline = null;
var sessions = new Dictionary<string, Held>();
var sessionsGate = new object();
// What GET /live-status reports: the accepted Shared Signals events (type and
// jti), the newest DemoEvents.MaxLiveEvents of them.
var events = new Queue<(string Type, string Jti)>();

try
{
    Configure(args);
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    Environment.Exit(1);
}

var listener = new HttpListener();
try
{
    listener.Prefixes.Add("http://+:" + port + "/");
    listener.Start();
}
catch
{
    listener.Close();
    listener = new HttpListener();
    listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
    listener.Start();
}
Console.WriteLine("saml2-sp demo on port " + port + ", configuration " + configPath);
var stopped = new ManualResetEventSlim(false);
using var term = PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx => { ctx.Cancel = true; Stop(); });
using var intr = PosixSignalRegistration.Create(PosixSignal.SIGINT, ctx => { ctx.Cancel = true; Stop(); });
// /healthz answers while the Shared Signals client certificate is still
// being written. Building the provider waits for those files, so the accept
// loop starts first. A request that needs the provider waits with it, and a
// failure is kept and shown on the pages.
var serve = Task.Run(() =>
{
    while (listener.IsListening)
    {
        HttpListenerContext ctx;
        try { ctx = listener.GetContext(); }
        catch { break; }
        ThreadPool.UnsafeQueueUserWorkItem(_ =>
        {
            try { Route(ctx); }
            catch { try { ctx.Response.Abort(); } catch { } }
        }, null);
    }
});
try { Provider(); } catch (Exception ex) { Console.WriteLine("saml2-sp demo: the service provider could not be built: " + ex.Message); }
stopped.Wait();
receiver?.Stop();
#if IYA_PEP
try { spValue?.Pep?.Stop(); } catch { }
try { spValue?.Pep?.Close(); } catch { }
#endif
try { listener.Close(); } catch { }
serve.Wait(TimeSpan.FromSeconds(2));

void Stop() => stopped.Set();

void Configure(string[] argv)
{
    if (Environment.GetEnvironmentVariable("PORT") is { Length: > 0 } rawPort)
    {
        if (!int.TryParse(rawPort, out port) || port < 1 || port > 65535)
            throw new InvalidOperationException("PORT is not a port");
    }
    var envPublic = Environment.GetEnvironmentVariable("PUBLIC_URL");
    publicUrl = (envPublic ?? "").TrimEnd('/');
    publicGiven = !string.IsNullOrEmpty(envPublic);
    configPath = Environment.GetEnvironmentVariable("SAML_CONFIG") ?? "";
    for (var i = 0; i < argv.Length; i++)
    {
        switch (argv[i])
        {
            case "--public-url":
                if (i + 1 >= argv.Length) throw new InvalidOperationException("--public-url needs a value");
                i++;
                publicUrl = argv[i].TrimEnd('/');
                publicGiven = true;
                break;
            case "--config":
                if (i + 1 >= argv.Length) throw new InvalidOperationException("--config needs a value");
                i++;
                configPath = argv[i];
                break;
            default:
                throw new InvalidOperationException("Unknown argument " + argv[i]);
        }
    }
    if (publicGiven && publicUrl.Length == 0) throw new InvalidOperationException("--public-url is empty");
    if (configPath.Length == 0) configPath = "demo/saml.json";
    configPath = Path.GetFullPath(configPath);
    var sessionSecret = Environment.GetEnvironmentVariable("SESSION_SECRET");
    if (!string.IsNullOrEmpty(sessionSecret)) secret = Encoding.UTF8.GetBytes(sessionSecret);
    else
    {
        secret = new byte[32];
        RandomNumberGenerator.Fill(secret);
    }
    var file = ReadFile();
    if (file.TryGetValue("signals", out var signals) && signals is false)
    {
        signalsOff = true;
        receiverState = "not configured (signals are off)";
    }
    if (!signalsOff && file.TryGetValue("ssf", out var ssfRaw) && ssfRaw is Dictionary<string, object?> ssf)
    {
        ssfTransmitter = ssf.TryGetValue("transmitter", out var tx) && tx is string text ? text : "";
        if (ssf.TryGetValue("pollIntervalMs", out var interval))
        {
            if (interval is long whole) ssfPollMs = (int)whole;
            else if (interval is double number) ssfPollMs = (int)number;
            else if (interval is int numberInt) ssfPollMs = numberInt;
        }
    }
    if (!signalsOff && ssfTransmitter.Length == 0)
        receiverState = "not configured (no ssf block in the configuration file)";
    secureCookies = SecureFrom(PortOverrides());
}

Dictionary<string, object?> ReadFile()
{
    try
    {
        return ConfigFile.ParseObject(File.ReadAllText(configPath));
    }
    catch
    {
        return new Dictionary<string, object?>();
    }
}

Dictionary<string, object?> PortOverrides()
{
    var file = ReadFile();
    var entity = file.TryGetValue("entityId", out var entityRaw) && entityRaw is string entityText ? entityText : "";
    var acs = file.TryGetValue("acsUrl", out var acsRaw) && acsRaw is string acsText ? acsText : "";
    if (entity.Length == 0 || acs.Length == 0) return new Dictionary<string, object?>();
    (entity, acs) = Endpoints(entity, acs);
    return new Dictionary<string, object?> { ["entityId"] = entity, ["acsUrl"] = acs };
}

(string Entity, string Acs) Endpoints(string entity, string acs)
{
    if (publicGiven && publicUrl.Length > 0) return (ReplaceOrigin(entity, publicUrl), ReplaceOrigin(acs, publicUrl));
    return (OnPort(entity, port), OnPort(acs, port));
}

static string ReplaceOrigin(string value, string publicBase)
{
    if (!Uri.TryCreate(publicBase, UriKind.Absolute, out var basis) || !Uri.TryCreate(value, UriKind.Absolute, out var parsed))
        return value;
    var builder = new UriBuilder(parsed) { Scheme = basis.Scheme, Host = basis.Host };
    builder.Port = basis.IsDefaultPort ? -1 : basis.Port;
    return builder.Uri.AbsoluteUri;
}

static string OnPort(string raw, int number)
{
    if (!Uri.TryCreate(raw, UriKind.Absolute, out var parsed)) return raw;
    var host = parsed.Host;
    if (host is not ("localhost" or "127.0.0.1" or "[::1]" or "::1")) return raw;
    var builder = new UriBuilder(parsed) { Port = number };
    return builder.Uri.AbsoluteUri;
}

bool SecureFrom(Dictionary<string, object?> overrides)
{
    var acs = overrides.TryGetValue("acsUrl", out var raw) && raw is string text && text.Length > 0 ? text : "http://localhost:" + port + "/";
    if (!Uri.TryCreate(acs, UriKind.Absolute, out var parsed)) return true;
    return parsed.Scheme == "https" || parsed.Host is "localhost" or "127.0.0.1";
}

void WaitForSsfClientFiles()
{
    Dictionary<string, object?> file;
    try { file = ConfigFile.ParseObject(File.ReadAllText(configPath)); }
    catch { return; }
    if (file.TryGetValue("signals", out var signals) && signals is bool on && !on) return;
    if (!file.TryGetValue("ssf", out var ssfRaw) || ssfRaw is not Dictionary<string, object?> ssf) return;
    var paths = new List<string>();
    foreach (var member in new[] { "clientKey", "clientCertificate" })
    {
        if (!ssf.TryGetValue(member, out var raw) || raw is not string value || value.Length == 0) continue;
        var text = value.StartsWith("file:") ? value[5..] : value;
        if (text.Length == 0 || text.Contains("-----BEGIN") || text.StartsWith("env:")) continue;
        var rooted = Path.IsPathRooted(text) ? text : Path.GetFullPath(Path.Combine(Path.GetDirectoryName(configPath) ?? "", text));
        paths.Add(rooted);
    }
    if (paths.Count == 0) return;
    if (ssfWaitDeadline == null)
    {
        var seconds = 30.0;
        var env = Environment.GetEnvironmentVariable("SSF_CLIENT_WAIT_SECONDS");
        if (!string.IsNullOrEmpty(env) && double.TryParse(env, out var parsed)) seconds = parsed;
        if (double.IsNaN(seconds) || double.IsInfinity(seconds) || seconds < 0) seconds = 0;
        ssfWaitDeadline = DateTime.UtcNow.AddSeconds(seconds);
    }
    foreach (var path in paths)
    {
        while (true)
        {
            try
            {
                var info = new FileInfo(path);
                if (info.Exists && info.Length > 0) break;
            }
            catch { }
            if (DateTime.UtcNow >= ssfWaitDeadline) return;
            Thread.Sleep(200);
        }
    }
}

ServiceProvider Provider()
{
    WaitForSsfClientFiles();
    lock (spGate)
    {
        if (!spReady)
        {
            try
            {
                spValue = ServiceProvider.FromFile(configPath, PortOverrides(), null);
                StartReceiver(spValue);
            }
            catch (Exception ex)
            {
                spErr = ex;
            }
            spReady = true;
        }
    }
    if (spErr != null) throw spErr;
    return spValue!;
}

void StartReceiver(ServiceProvider sp)
{
    if (sp.Config.Signals is false)
    {
        receiverState = "not configured (signals are off)";
        return;
    }
    if (ssfTransmitter.Length == 0 || receiver != null) return;
    var cert = sp.Config.SsfClientCertificate;
    var key = sp.Config.SsfClientKey;
    if (cert.Length == 0 || key.Length == 0)
    {
        cert = sp.Config.CertificatePem;
        key = sp.Config.PrivateKeyPem;
    }
    var tls = new TlsOptions
    {
        Cert = cert,
        Key = key,
        Ca = sp.Config.IdpCa,
    };
    SignalsReceiver built;
    try
    {
        built = SignalsReceiver.Create(new ReceiverOptions
        {
            Transmitter = ssfTransmitter,
            Tls = tls,
            Description = "saml2-sp demo (" + sp.Config.EntityId + ")",
            PollIntervalMs = ssfPollMs,
            OnEndSessions = (ids, _) =>
            {
                lock (sessionsGate)
                    foreach (var id in ids) sessions.Remove(id);
                Console.WriteLine("ssf: ended " + ids.Count + " local session(s)");
                return null;
            },
        });
        built.On("*", Remember);
#if IYA_PEP
        if (sp.Pep != null)
        {
            built.UsePep(sp.Pep);
            var add = true;
            var file = ReadFile();
            if (file.TryGetValue("ssf", out var ssfRaw) && ssfRaw is Dictionary<string, object?> block)
                add = SignalsReceiver.AddSubjectsSetting(block);
            built.AddSubjects(add);
        }
#endif
    }
    catch (Exception ex)
    {
        receiverState = "not running: " + ex.Message;
        return;
    }
    receiver = built;
    Task.Run(() =>
    {
        try
        {
            built.Start();
            var stream = built.Stream.TryGetValue("stream_id", out var id) && id is string text ? text : "";
            receiverState = "polling stream " + stream + " at " + ssfTransmitter;
        }
        catch (Exception ex)
        {
            receiverState = "not running: " + ex.Message;
            Console.WriteLine("ssf: the receiver did not start: " + ex.Message);
            if (receiver == built) receiver = null;
        }
    });
}

// Records an accepted Shared Signals event for GET /live-status; every signed-in
// user sees the list. iya-sts main may set the assertion's SessionIndex to the
// assertion id, while the CAEP session-revoked subject names the sign-on session,
// so the index finds nobody and OnEndSessions is not asked to end this login.
// Then this demo ends the sessions of the PERSON (or email) the event names, and
// nobody else's. That is demo code: the library matches as the specification says.
Exception? Remember(SignalEvent evt)
{
    var current = receiver;
    var ended = DemoEvents.UnmatchedRevocation(evt, current?.SessionIndex);
    lock (sessionsGate)
    {
        DemoEvents.Record(events, evt);
        foreach (var id in ended) sessions.Remove(id);
    }
    foreach (var id in ended) current?.Untrack(id);
    if (ended.Count > 0) Console.WriteLine("ssf: session-revoked matched no provider session; ended " + ended.Count + " local session(s) of the person it names");
    return null;
}

// GET /live-status: signedIn, subject, receiver, and the accepted events (type, jti).
// It never includes tokens or assertions.
void LiveStatus(HttpListenerContext ctx)
{
    var current = CurrentSession(ctx.Request);
    List<Dictionary<string, object?>> seen;
    lock (sessionsGate)
        seen = events.Select(item => new Dictionary<string, object?> { ["type"] = item.Type, ["jti"] = item.Jti }).ToList();
    var bodyMap = new Dictionary<string, object?>
    {
        ["signedIn"] = current != null,
        ["subject"] = current == null ? null : DisplayName(current.Login),
        ["receiver"] = receiverState,
        ["events"] = seen,
    };
    if (HasPep()) bodyMap["pep"] = PepStatusMap();
    var body = JsonMaps.Stringify(bodyMap);
    ctx.Response.AppendHeader("cache-control", "no-store");
    WriteBytes(ctx, 200, body, "application/json");
}

void Route(HttpListenerContext ctx)
{
    var path = ctx.Request.Url?.AbsolutePath ?? "/";
    if (path == "/healthz")
    {
        WriteBytes(ctx, 200, "ok", "text/plain");
        return;
    }
    if (path == "/live-status" && ctx.Request.HttpMethod == "GET")
    {
        LiveStatus(ctx);
        return;
    }
    switch (path)
    {
        case "/styles.css":
            ServeFile(ctx, "demo/public/styles.css", "text/css");
            return;
        case "/app.js":
            ServeFile(ctx, "demo/public/app.js", "text/javascript");
            return;
        case "/pep.js":
            ServeFile(ctx, "demo/public/pep.js", "text/javascript");
            return;
        case "/saml/metadata":
            try
            {
                WriteBytes(ctx, 200, Provider().Metadata(), "application/samlmetadata+xml");
            }
            catch (Exception ex)
            {
                WriteBytes(ctx, 500, ex.Message, "text/plain");
            }
            return;
        case "/login" when ctx.Request.HttpMethod == "GET":
            Login(ctx);
            return;
        case "/saml/acs" when ctx.Request.HttpMethod is "GET" or "POST":
            Acs(ctx);
            return;
        case "/logout" when ctx.Request.HttpMethod == "POST":
            Logout(ctx);
            return;
        case "/signals/verify" when ctx.Request.HttpMethod == "POST":
            VerifySignals(ctx);
            return;
        case "/" when ctx.Request.HttpMethod == "GET":
            Page(ctx);
            return;
    }
    if (path == "/attribute-protected")
    {
        Protected(ctx, ctx.Request.HttpMethod == "GET" ? "read" : "write", "attribute-protected", "attr1");
        return;
    }
    if (path.StartsWith("/orders/", StringComparison.Ordinal))
    {
        var id = path[8..];
        if (id.Length > 0 && !id.Contains('/'))
        {
            Protected(ctx, ctx.Request.HttpMethod == "GET" ? "read" : "write", "order", id);
            return;
        }
    }
    if (path == "/pep-status" && ctx.Request.HttpMethod == "GET")
    {
        PepStatus(ctx, false);
        return;
    }
    if (path == "/pep-status.html" && ctx.Request.HttpMethod == "GET")
    {
        PepStatus(ctx, true);
        return;
    }
    WriteBytes(ctx, 404, "not found", "text/plain");
}

void Page(HttpListenerContext ctx)
{
    var problem = "";
    try { Provider(); }
    catch (Exception ex) { problem = "The service provider is not configured yet: " + ex.Message + ". Run the setup script (python scripts/configure_iya_sts.py)."; }
    var current = CurrentSession(ctx.Request);
    var body = "<h1>SAML service provider</h1>";
    if (problem.Length > 0 && current == null) body += "<p class=\"problem\">" + WebUtility.HtmlEncode(problem) + "</p>";
    var scripts = false;
    if (current != null)
    {
        var name = DisplayName(current.Login);
        var tab = TabOf(ctx.Request.QueryString["tab"] ?? "");
        List<(string Type, string Jti)> seen;
        lock (sessionsGate) seen = events.ToList();
        var identity = "<p>Shared Signals: " + WebUtility.HtmlEncode(receiverState) + "</p>"
            + "<p>Signed in as <strong>" + WebUtility.HtmlEncode(name) + "</strong> (" + WebUtility.HtmlEncode(current.Login.Binding) + ").</p>"
            + "<form method=\"post\" action=\"/logout\"><button type=\"submit\">Log out</button></form>";
        var panel = tab switch
        {
            "events" => EventsPanel(ctx.Request.QueryString["verify"] ?? "", seen),
            "pep" => PolicyPanel(),
            _ => identity,
        };
        body = SiteNav() + body + SectionTabs(tab, seen.Count)
            + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + panel + "</div>";
        scripts = HasPep();
    }
    else
    {
        body += "<p>Shared Signals: " + WebUtility.HtmlEncode(receiverState) + "</p>";
        if (problem.Length == 0) body += "<p><a href=\"/login\">Sign in</a></p>";
    }
    WritePage(ctx, "saml2-sp", body, 200, scripts);
}

static string TabOf(string asked) => asked is "events" or "pep" ? asked : "identity";

static string SectionTabs(string active, int count)
{
    var shown = count == 0 ? "" : count.ToString(System.Globalization.CultureInfo.InvariantCulture);
    var eventsLabel = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
    return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
        + TabLink("identity", "Identity", active)
        + TabLink("events", eventsLabel, active)
        + TabLink("pep", "Policy enforcement", active)
        + "</nav>";
}

static string TabLink(string id, string label, string active)
{
    var selected = id == active ? "true" : "false";
    return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
}

string EventsPanel(string verify, List<(string Type, string Jti)> items)
{
    var notice = verify switch
    {
        "sent" => "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>",
        "refused" => "<p class=\"problem\">The transmitter refused the verification request.</p>",
        _ => "",
    };
    var list = "";
    for (var i = items.Count - 1; i >= 0; i--)
    {
        var jti = items[i].Jti.Length == 0 ? "" : "<p><small>jti " + WebUtility.HtmlEncode(items[i].Jti) + "</small></p>";
        list += "<li class=\"log-item\"><p>" + WebUtility.HtmlEncode(items[i].Type) + "</p>" + jti + "</li>";
    }
    if (list.Length == 0) list = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
    return notice + "<p><small>Shared Signals: " + WebUtility.HtmlEncode(receiverState) + "</small></p>"
        + "<form id=\"verify-form\" method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>"
        + "<ul class=\"log\" id=\"log\">" + list + "</ul>";
}

void VerifySignals(HttpListenerContext ctx)
{
    if (CurrentSession(ctx.Request) == null)
    {
        ctx.Response.StatusCode = 303;
        ctx.Response.Headers.Add("Location", "/");
        ctx.Response.Headers.Add("cache-control", "no-store");
        ctx.Response.Close();
        return;
    }
    var outcome = "refused";
    var current = receiver;
    if (current != null)
    {
        try
        {
            current.Verify("demo-" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
            outcome = "sent";
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("ssf: verification request refused: " + ex.Message);
        }
    }
    ctx.Response.StatusCode = 303;
    ctx.Response.Headers.Add("Location", "/?tab=events&verify=" + outcome);
    ctx.Response.Headers.Add("cache-control", "no-store");
    ctx.Response.Close();
}

// The policy tab keeps the status fragment the home page used to draw on its own.
string PolicyPanel()
{
    if (!HasPep())
        return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
    return "<div id=\"pep-panel\">" + PepFragment() + "</div>";
}

void Login(HttpListenerContext ctx)
{
    ServiceProvider sp;
    try { sp = Provider(); }
    catch (Exception ex)
    {
        WritePage(ctx, "Sign-in", "<h1>Sign-in is not available</h1><p class=\"problem\">" + WebUtility.HtmlEncode(ex.Message) + "</p>", 500);
        return;
    }
    var asked = ctx.Request.QueryString["binding"] ?? "";
    var responseBinding = asked is "post" or "redirect" or "artifact" ? asked : "";
    var nonce = WorldB64(Random(16));
    LoginRequest req;
    try { req = sp.Login(new LoginOptions { RelayState = "/", Nonce = nonce, ResponseBinding = responseBinding }); }
    catch (Exception ex)
    {
        WritePage(ctx, "Sign-in", "<h1>Sign-in failed</h1><p class=\"problem\">" + WebUtility.HtmlEncode(ex.Message) + "</p>", 400);
        return;
    }
    SetCookie(ctx, PendingCookie, Seal(new Dictionary<string, object?> { ["ids"] = new List<string> { req.Id } }), AcsPath(sp), 600, "None");
    if (req.Binding == "redirect")
    {
        ctx.Response.Headers.Add("referrer-policy", "no-referrer");
        ctx.Response.StatusCode = 302;
        ctx.Response.RedirectLocation = req.Url;
        ctx.Response.Close();
        return;
    }
    var origin = new Uri(req.Url);
    ctx.Response.Headers.Add("content-security-policy", "default-src 'none'; script-src 'nonce-" + nonce + "'; form-action " + origin.Scheme + "://" + origin.Host + "; frame-ancestors 'none'; base-uri 'none'");
    WriteBytes(ctx, 200, req.Html, "text/html; charset=utf-8");
}

void Acs(HttpListenerContext ctx)
{
    ServiceProvider sp;
    try { sp = Provider(); }
    catch (Exception ex)
    {
        WritePage(ctx, "Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">" + WebUtility.HtmlEncode(ex.Message) + "</p>", 400);
        return;
    }
    string? body = null;
    if (ctx.Request.HttpMethod == "POST")
    {
        using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
        var raw = reader.ReadToEnd();
        if (raw.Length > 512 * 1024) raw = raw[..(512 * 1024)];
        body = raw;
    }
    var pending = Unseal(CookieValue(ctx.Request, PendingCookie));
    var ids = new List<string>();
    if (pending != null && pending.TryGetValue("ids", out var list) && list is List<object?> items)
        foreach (var item in items)
            if (item is string text) ids.Add(text);
    var rawUrl = ctx.Request.Url?.PathAndQuery ?? "/saml/acs";
    SamlLogin login;
    try { login = sp.Acs(ctx.Request.HttpMethod, rawUrl, body, ids); }
    catch (Exception ex)
    {
        SetCookie(ctx, PendingCookie, "", AcsPath(sp), 0, "None");
        WritePage(ctx, "Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">" + WebUtility.HtmlEncode(ex.Message) + "</p><p><a href=\"/\">Start again</a></p>", 400);
        return;
    }
    var sid = WorldB64(Random(32));
    var until = DateTimeOffset.UtcNow.AddMilliseconds(SessionMs);
    if (login.SessionNotOnOrAfter != null && login.SessionNotOnOrAfter.Value < until) until = login.SessionNotOnOrAfter.Value;
    lock (sessionsGate) sessions[sid] = new Held { Login = login, Expires = until };
    receiver?.Track(sid, login, until);
    Console.WriteLine("signed in " + login.NameId + " by " + login.Binding + " (assertion " + login.AssertionId + ")");
    SetCookie(ctx, PendingCookie, "", AcsPath(sp), 0, "None");
    SetCookie(ctx, SessionCookie, sid, "/", (int)Math.Max(0, (until - DateTimeOffset.UtcNow).TotalSeconds), "Lax");
    ctx.Response.StatusCode = 303;
    ctx.Response.RedirectLocation = "/";
    ctx.Response.Close();
}

void Logout(HttpListenerContext ctx)
{
    var sid = CookieValue(ctx.Request, SessionCookie);
    if (sid.Length > 0)
    {
        lock (sessionsGate) sessions.Remove(sid);
        receiver?.Untrack(sid);
    }
    SetCookie(ctx, SessionCookie, "", "/", 0, "Lax");
    ctx.Response.StatusCode = 303;
    ctx.Response.RedirectLocation = "/";
    ctx.Response.Close();
}

Held? CurrentSession(HttpListenerRequest request)
{
    var sid = CookieValue(request, SessionCookie);
    if (sid.Length == 0) return null;
    lock (sessionsGate)
    {
        if (!sessions.TryGetValue(sid, out var found) || DateTimeOffset.UtcNow > found.Expires)
        {
            sessions.Remove(sid);
            return null;
        }
        return found;
    }
}

static string AcsPath(ServiceProvider sp)
{
    if (!Uri.TryCreate(sp.Config.AcsUrl, UriKind.Absolute, out var parsed) || parsed.AbsolutePath.Length == 0) return "/";
    return parsed.AbsolutePath;
}

static string CookieValue(HttpListenerRequest request, string name)
{
    var header = request.Headers["Cookie"];
    if (string.IsNullOrEmpty(header)) return "";
    foreach (var part in header.Split(';'))
    {
        var piece = part.Trim();
        var eq = piece.IndexOf('=');
        if (eq < 0) continue;
        if (piece[..eq] == name) return piece[(eq + 1)..];
    }
    return "";
}

void SetCookie(HttpListenerContext ctx, string name, string value, string path, int maxAge, string sameSite)
{
    var cookie = name + "=" + value + "; Path=" + path + "; Max-Age=" + maxAge + "; HttpOnly";
    if (secureCookies) cookie += "; Secure";
    cookie += "; SameSite=" + sameSite;
    ctx.Response.AppendHeader("Set-Cookie", cookie);
}

string Seal(Dictionary<string, object?> value)
{
    var raw = Encoding.UTF8.GetBytes(JsonMaps.Stringify(value));
    var mac = HMACSHA256.HashData(secret, raw);
    return WorldB64(raw) + "." + WorldB64(mac);
}

Dictionary<string, object?>? Unseal(string value)
{
    var parts = value.Split('.');
    if (parts.Length != 2) return null;
    byte[] raw;
    byte[] sig;
    try
    {
        raw = B64(parts[0]);
        sig = B64(parts[1]);
    }
    catch (FormatException)
    {
        return null;
    }
    var mac = HMACSHA256.HashData(secret, raw);
    if (!CryptographicOperations.FixedTimeEquals(sig, mac)) return null;
    try
    {
        return JsonMaps.Parse(Encoding.UTF8.GetString(raw)) as Dictionary<string, object?>;
    }
    catch
    {
        return null;
    }
}

static byte[] Random(int n)
{
    var buf = new byte[n];
    RandomNumberGenerator.Fill(buf);
    return buf;
}

static string WorldB64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static byte[] B64(string value)
{
    var text = value.Replace('-', '+').Replace('_', '/');
    text += (text.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
    return Convert.FromBase64String(text);
}

static void ServeFile(HttpListenerContext ctx, string path, string type)
{
    if (!File.Exists(path))
    {
        WriteBytes(ctx, 404, "not found", "text/plain");
        return;
    }
    WriteBytes(ctx, 200, File.ReadAllText(path), type);
}

static void WritePage(HttpListenerContext ctx, string title, string body, int status, bool scripts = false)
{
    var tags = scripts ? "<script src=\"/pep.js\"></script>" : "";
    var html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>" + WebUtility.HtmlEncode(title) + "</title><link rel=\"stylesheet\" href=\"/styles.css\"></head><body>" + body + tags + "</body></html>";
    WriteBytes(ctx, status, html, "text/html; charset=utf-8");
}

static string SiteNav() =>
    "<nav class=\"site-nav\" aria-label=\"Demo pages\"><a href=\"/\">Demo home</a><a href=\"/attribute-protected\">Attribute-protected</a><a href=\"/orders/42\">Order 42</a></nav>";

static string DisplayName(SamlLogin login)
{
    var name = login.Username();
    return string.IsNullOrEmpty(name) ? login.NameId : name;
}

bool HasPep()
{
    var file = ReadFile();
    return file.TryGetValue("pep", out var pep) && pep is Dictionary<string, object?>;
}

Dictionary<string, object?> PepStatusMap()
{
    if (!HasPep()) return new Dictionary<string, object?>();
#if !IYA_PEP
    return new Dictionary<string, object?> { ["enabled"] = false, ["running"] = false, ["lastError"] = "this demo was built without the embedded PEP (-p:IyaPep=true)" };
#else
    try
    {
        var sp = Provider();
        if (sp.Pep == null)
            return new Dictionary<string, object?> { ["running"] = false, ["lastError"] = "no pep section is configured" };
        return EmbeddedPep.StatusMap(sp.Pep);
    }
    catch (Exception ex)
    {
        return new Dictionary<string, object?> { ["running"] = false, ["lastError"] = ex.Message };
    }
#endif
}

string PepFragment() => "<h2>Policy enforcement</h2>" + PepPanes(PepStatusMap());

static string PepPanes(IReadOnlyDictionary<string, object?> status)
{
    var local = PepField(status, "mode") as string == "local";
    var decisions = new StringBuilder();
    decisions.Append(PepFact("Decisions", PepText(PepField(status, "decisions"))));
    decisions.Append(PepFact("Allowed", PepText(PepField(status, "allowed"))));
    decisions.Append(PepFact("Denied", PepText(PepField(status, "refused"))));
    decisions.Append(PepFact("Unavailable (no decision; refused)", PepText(PepField(status, "unavailable"))));
    decisions.Append(PepFact("Stopped by an obligation", PepText(PepField(status, "undischargeable"))));
    decisions.Append(PepFact("Mean time per decision", PepMicros(PepField(status, "meanDecisionMicros"))));
    decisions.Append(PepFact("Slowest decision", PepMicros(PepField(status, "maxDecisionMicros"))));
    if (!local)
        decisions.Append(PepFact("Permit cache", PepText(PepField(status, "permitCacheEntries")) + " held, " + PepText(PepField(status, "permitCacheHits")) + " answered from it"));
    var policy = new StringBuilder();
    policy.Append(PepFact("Policies held", local ? PepText(PepField(status, "policyCount")) : "\u2014 (central mode: iya-sts decides)"));
    policy.Append(PepFact("Last policy update", PepAgo(PepField(status, "sincePolicyUpdateMs"))));
    policy.Append(PepFact("Last pull (changed or not)", PepAgo(PepField(status, "sinceLastPullMs"))));
    policy.Append(PepFact("Next scheduled pull", PepAhead(PepField(status, "untilNextPullMs"))));
    policy.Append(PepFact("Pulls", PepText(PepField(status, "pulls")) + " (" + PepText(PepField(status, "pullsChanged")) + " brought changes, " + PepText(PepField(status, "pullFailures")) + " failed)"));
    policy.Append(PepFact("Policy-change events", PepText(PepField(status, "eventsReceived")) + " acted on, " + PepText(PepField(status, "eventsIgnored")) + " for another PEP; last " + PepAgo(PepField(status, "sinceLastEventMs"))));
    policy.Append(PepFact("Catalogue claims sent", PepText(PepField(status, "catalogueSubjectProperties"))));
    if (local) policy.Append(PepFact("Policy set version", PepText(PepField(status, "syncToken"))));
    policy.Append(PepFact("Catalogue version", PepText(PepField(status, "catalogueToken"))));
    var up = PepAhead(PepField(status, "uptimeMs"));
    if (up.StartsWith("in ", StringComparison.Ordinal)) up = up[3..];
    var who = new StringBuilder();
    who.Append(PepFact("Name", PepText(PepField(status, "name"))));
    who.Append(PepFact("Mode", PepText(PepField(status, "mode"))));
    who.Append(PepFact("Application", PepText(PepField(status, "application"))));
    who.Append(PepFact("iya-sts", PepText(PepField(status, "pdpUrl"))));
    who.Append(PepFact("Registered", PepText(PepField(status, "registered"))));
    who.Append(PepFact("Running", PepText(PepField(status, "running")) + " (up " + up + ")"));
    who.Append(PepFact("Policy-change events on the stream", PepText(PepField(status, "eventStream"))));
    who.Append(PepFact("Protocol version", PepText(PepField(status, "protocolVersion"))));
    who.Append(PepFact("Key thumbprint", PepText(PepField(status, "keyThumbprint"))));
    var control = new StringBuilder();
    control.Append(PepFact("Heartbeats", PepText(PepField(status, "heartbeats")) + " (" + PepText(PepField(status, "heartbeatFailures")) + " failed)"));
    control.Append(PepFact("Last heartbeat", PepAgo(PepField(status, "sinceLastHeartbeatMs"))));
    control.Append(PepFact("Next heartbeat", PepAhead(PepField(status, "untilNextHeartbeatMs"))));
    control.Append(PepFact("Registrations", PepText(PepField(status, "registrations"))));
    control.Append(PepFact("Decision records", PepText(PepField(status, "recordsQueued")) + " queued, " + PepText(PepField(status, "recordsShipped")) + " sent, " + PepText(PepField(status, "recordsDropped")) + " dropped"));
    var html = new StringBuilder();
    if (PepField(status, "lastError") is string problem && problem.Length > 0)
        html.Append("<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">").Append(WebUtility.HtmlEncode(problem)).Append("</p></details>");
    html.Append(PepPane("pep-decisions", "Decisions", decisions.ToString()));
    html.Append(PepPane("pep-cached-policy", "Cached policy", policy.ToString()));
    html.Append(PepPane("pep-the-pep", "The PEP", who.ToString()));
    html.Append(PepPane("pep-control-plane", "Control plane", control.ToString()));
    return html.ToString();
}

static string PepPane(string id, string title, string rows) =>
    "<details class=\"card pane\" id=\"" + id + "\" open><summary><h2>" + WebUtility.HtmlEncode(title) + "</h2></summary><table class=\"facts\">" + rows + "</table></details>";

static string PepFact(string label, string value) =>
    "<tr><th>" + WebUtility.HtmlEncode(label) + "</th><td>" + WebUtility.HtmlEncode(value) + "</td></tr>";

static object? PepField(IReadOnlyDictionary<string, object?> status, string key) =>
    status.TryGetValue(key, out var value) ? value : null;

static string PepText(object? value)
{
    if (value == null) return "\u2014";
    if (value is string text) return text.Length == 0 ? "\u2014" : text;
    if (value is bool bit) return bit ? "yes" : "no";
    return Convert.ToString(value, CultureInfo.InvariantCulture) ?? "\u2014";
}

static string PepAgo(object? value) => PepWhen(value, true);

static string PepAhead(object? value) => PepWhen(value, false);

static string PepWhen(object? value, bool ago)
{
    var ms = PepWhole(value);
    if (ms == null) return "\u2014";
    var seconds = ms.Value < 0 ? 0 : ms.Value / 1000;
    if (seconds == 0) return ago ? "just now" : "now";
    string text;
    if (seconds < 120) text = seconds.ToString(CultureInfo.InvariantCulture) + " s";
    else if (seconds < 7200) text = (seconds / 60).ToString(CultureInfo.InvariantCulture) + " min " + (seconds % 60).ToString(CultureInfo.InvariantCulture) + " s";
    else text = (seconds / 3600).ToString(CultureInfo.InvariantCulture) + " h " + ((seconds % 3600) / 60).ToString(CultureInfo.InvariantCulture) + " min";
    return ago ? text + " ago" : "in " + text;
}

static string PepMicros(object? value)
{
    var n = PepWhole(value);
    if (n == null || n < 0) return "\u2014";
    if (n >= 1000) return (n.Value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " ms";
    return n.Value.ToString(CultureInfo.InvariantCulture) + " \u00B5s";
}

static long? PepWhole(object? value)
{
    switch (value)
    {
        case null:
        case string:
        case bool:
            return null;
        case int n:
            return n;
        case long n:
            return n;
        case uint n:
            return n;
        default:
            try { return Convert.ToInt64(value, CultureInfo.InvariantCulture); }
            catch (Exception) { return null; }
    }
}

void PepStatus(HttpListenerContext ctx, bool fragment)
{
    if (CurrentSession(ctx.Request) == null)
    {
        if (fragment) WriteBytes(ctx, 401, "Sign in first", "text/plain; charset=utf-8");
        else
        {
            ctx.Response.AppendHeader("cache-control", "no-store");
            WriteBytes(ctx, 401, "{\"signedIn\":false}", "application/json");
        }
        return;
    }
    if (fragment)
    {
        WriteBytes(ctx, 200, PepFragment(), "text/html; charset=utf-8");
        return;
    }
    ctx.Response.AppendHeader("cache-control", "no-store");
    WriteBytes(ctx, 200, JsonMaps.Stringify(new Dictionary<string, object?> { ["pep"] = PepStatusMap() }), "application/json");
}

void Protected(HttpListenerContext ctx, string action, string resourceType, string resourceId)
{
    var current = CurrentSession(ctx.Request);
    if (current == null)
    {
        WritePage(ctx, "Sign in first", "<h1>Sign in first</h1><p><a class=\"button primary\" href=\"/login\">Sign in</a></p>", 401);
        return;
    }
#if !IYA_PEP
    // Built without the embedded PEP: nothing can be decided, and only a
    // Permit is ever a 200.
    WritePage(ctx, "Not allowed", SiteNav() + "<h1>Not allowed</h1><p class=\"problem\">This demo was built without the embedded PEP.</p>", 403, true);
#else
    Decision decision;
    try
    {
        ServiceProvider sp;
        try { sp = Provider(); }
        catch
        {
            WritePage(ctx, "Not allowed", SiteNav() + "<h1>Not allowed</h1><p class=\"problem\">No decision could be asked for: the service provider is not configured</p>", 403, true);
            return;
        }
        if (sp.Pep == null) decision = Decision.Unavailable("no pep section is configured");
        else
        {
            var access = Access.Of(action, resourceType, resourceId);
            var sid = CookieValue(ctx.Request, SessionCookie);
            decision = receiver != null
                ? sp.DecideSession(receiver.SessionIndex, sid, current.Login, access)
                : sp.Decide(current.Login, access);
        }
    }
    catch (Exception ex)
    {
        decision = Decision.Unavailable(ex.Message);
    }
    var (title, body) = DecisionBody(action, resourceType, resourceId, decision);
    WritePage(ctx, title, SiteNav() + body, decision.HttpStatus, true);
#endif
}

#if IYA_PEP
static (string Title, string Body) DecisionBody(string action, string resourceType, string resourceId, Decision decision)
{
    var kind = decision.Kind.ToString().ToUpperInvariant();
    var why = WebUtility.HtmlEncode(decision.Why);
    if (resourceType == "attribute-protected")
    {
        var note = "<p><small>The policy permits read on attribute-protected when attr1 is abc123. The PEP asked the PIP; the value is not in the assertion.</small></p>";
        if (kind == "PERMIT")
            return ("Attribute-protected", "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>" + note);
        if (kind == "DENY")
            return ("Forbidden", "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + why + "</p>" + note);
        return ("Forbidden", "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + why + "</p>");
    }
    var extra = "";
    if (decision.Obligations.Count > 0)
    {
        var names = string.Join(", ", decision.Obligations.Select(item => WebUtility.HtmlEncode(item.Kind.Length > 0 ? item.Kind : item.Id)));
        extra = "<p><small>Obligations: " + names + "</small></p>";
    }
    var actionHtml = WebUtility.HtmlEncode(action);
    var idHtml = WebUtility.HtmlEncode(resourceId);
    if (kind == "PERMIT")
        return ("Order " + resourceId, "<h1>Order " + idHtml + "</h1><p>The PEP permitted <code>" + actionHtml + "</code>.</p>" + extra);
    if (kind == "DENY")
        return ("Forbidden", "<h1>Not allowed</h1><p class=\"problem\">The PEP denied <code>" + actionHtml + "</code> on order " + idHtml + ": " + why + "</p>");
    return ("Forbidden", "<h1>No decision</h1><p class=\"problem\">The PEP could not decide.</p>");
}
#endif

static void WriteBytes(HttpListenerContext ctx, int status, string body, string type)
{
    var bytes = Encoding.UTF8.GetBytes(body);
    ctx.Response.StatusCode = status;
    ctx.Response.ContentType = type;
    ctx.Response.ContentLength64 = bytes.Length;
    ctx.Response.OutputStream.Write(bytes);
    ctx.Response.OutputStream.Close();
}

sealed class Held
{
    public SamlLogin Login { get; init; } = null!;
    public DateTimeOffset Expires { get; init; }
}

/// <summary>The demo's Shared Signals bookkeeping, kept apart so the tests can call it.</summary>
public static class DemoEvents
{
    /// <summary>How many accepted events /live-status keeps; older ones are dropped.</summary>
    public const int MaxLiveEvents = 200;

    /// <summary>Remembers one event, dropping the oldest past the cap. The caller holds the events' lock.</summary>
    public static void Record(Queue<(string Type, string Jti)> events, SignalEvent evt)
    {
        events.Enqueue((evt.Type, evt.Jti));
        while (events.Count > MaxLiveEvents) events.Dequeue();
    }

    /// <summary>
    /// The local sessions a session-revoked that matched no provider session
    /// is about: those of the person, or else the email, its subject names.
    /// An event that names neither, or names someone not signed in here, ends
    /// nothing.
    /// </summary>
    public static List<string> UnmatchedRevocation(SignalEvent evt, MemorySessionIndex? index)
    {
        var found = new List<string>();
        if (index == null || evt.Type != Events.Event["session_revoked"] || evt.Sessions.Count > 0) return found;
        if (evt.Subject.TryGetValue("person", out var person) && person.Length > 0) found.AddRange(index.ByPerson(person));
        if (evt.Subject.TryGetValue("email", out var email) && email.Length > 0)
            foreach (var id in index.ByEmail(email))
                if (!found.Contains(id)) found.Add(id);
        return found;
    }
}
