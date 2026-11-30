// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IyaSec.Saml;

public sealed class TlsOptions
{
    public string Ca { get; init; } = "";
    public string Cert { get; init; } = "";
    public string Key { get; init; } = "";
}

// Every back-channel request. Safe from any thread: the clients are shared
// and reused (see ClientFor). Send blocks the calling thread; SendAsync does not.
static class HttpSend
{
    const int MaxBytes = 2 * 1024 * 1024;

    internal sealed class Answer
    {
        public int Status { get; init; }
        public string ContentType { get; init; } = "";
        public string Body { get; init; } = "";
    }

    internal static Answer Send(string rawUrl, string method, IReadOnlyDictionary<string, string> headers, string body, TlsOptions? tls, string code)
    {
        // A URL with whitespace or a control character is refused before any
        // parser reads it (Uri trims and escapes some of them), so two parsers
        // cannot disagree about its host. The message does not repeat the URL,
        // which may carry a secret.
        foreach (var c in rawUrl)
            if (char.IsWhiteSpace(c) || char.IsControl(c))
                throw new SamlException(code, "a URL containing whitespace or a control character is refused");
        if (!(rawUrl.StartsWith("https://", StringComparison.Ordinal) || rawUrl.StartsWith("http://", StringComparison.Ordinal)))
            throw new SamlException(code, rawUrl + " is not an http(s) URL");
        // Every fetch this library makes goes through here: the identity
        // provider's metadata (its signing keys), the ArtifactResolve (the
        // signed request out, the assertion back) and the Shared Signals
        // transmitter (SETs, its JWKS and the bearer token). None of them may
        // travel in the clear off this machine, so plain http is refused
        // before any DNS lookup or connection unless the host is loopback.
        var plain = rawUrl.StartsWith("http://", StringComparison.Ordinal);
        if (plain) RefusePlainHttpOffLoopback(rawUrl, code);
        var client = ClientFor(rawUrl, plain, tls, code);
        using var request = Request(rawUrl, method, headers, body);
        HttpResponseMessage response;
        try
        {
            response = client.Send(request);
        }
        catch (Exception ex)
        {
            throw Failure(ex, rawUrl, code);
        }
        using (response)
        {
            using var stream = response.Content.ReadAsStream();
            return Read(response, stream, rawUrl, code);
        }
    }

    /// <summary>
    /// <see cref="Send"/> without blocking a thread: the same checks, the same
    /// shared clients, and the request and body awaited.
    /// </summary>
    internal static async Task<Answer> SendAsync(string rawUrl, string method, IReadOnlyDictionary<string, string> headers, string body, TlsOptions? tls, string code, CancellationToken cancel = default)
    {
        foreach (var c in rawUrl)
            if (char.IsWhiteSpace(c) || char.IsControl(c))
                throw new SamlException(code, "a URL containing whitespace or a control character is refused");
        if (!(rawUrl.StartsWith("https://", StringComparison.Ordinal) || rawUrl.StartsWith("http://", StringComparison.Ordinal)))
            throw new SamlException(code, rawUrl + " is not an http(s) URL");
        var plain = rawUrl.StartsWith("http://", StringComparison.Ordinal);
        if (plain) RefusePlainHttpOffLoopback(rawUrl, code);
        var client = ClientFor(rawUrl, plain, tls, code);
        using var request = Request(rawUrl, method, headers, body);
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw Failure(ex, rawUrl, code);
        }
        using (response)
        {
            await using var stream = await response.Content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            using var memory = new MemoryStream();
            var buffer = new byte[8192];
            while (true)
            {
                var n = await stream.ReadAsync(buffer, cancel).ConfigureAwait(false);
                if (n <= 0) break;
                if (memory.Length + n > MaxBytes)
                    throw new SamlException(code, rawUrl + " answered more than " + MaxBytes + " bytes");
                memory.Write(buffer, 0, n);
            }
            return AnswerOf(response, memory.ToArray());
        }
    }

    static Answer Read(HttpResponseMessage response, Stream stream, string rawUrl, string code)
    {
        using var memory = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var n = stream.Read(buffer, 0, buffer.Length);
            if (n <= 0) break;
            if (memory.Length + n > MaxBytes)
                throw new SamlException(code, rawUrl + " answered more than " + MaxBytes + " bytes");
            memory.Write(buffer, 0, n);
        }
        return AnswerOf(response, memory.ToArray());
    }

    static Answer AnswerOf(HttpResponseMessage response, byte[] payload)
    {
        var type = response.Content.Headers.ContentType?.ToString() ?? "";
        return new Answer { Status = (int)response.StatusCode, ContentType = type, Body = System.Text.Encoding.UTF8.GetString(payload) };
    }

    static SamlException Failure(Exception ex, string rawUrl, string code)
    {
        var message = ex.ToString().ToLowerInvariant();
        if (message.Contains("timeout") || message.Contains("timed out"))
            return new SamlException(code, rawUrl + " did not answer within 15 s", ex);
        return new SamlException(code, rawUrl + ": " + ex.Message, ex);
    }

    static HttpRequestMessage Request(string rawUrl, string method, IReadOnlyDictionary<string, string> headers, string body)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), rawUrl);
        foreach (var pair in headers) request.Headers.TryAddWithoutValidation(pair.Key, pair.Value);
        if (method is not "GET" and not "HEAD")
            request.Content = new StringContent(body, System.Text.Encoding.UTF8);
        if (request.Content != null && headers.TryGetValue("content-type", out var contentType))
            request.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(contentType);
        return request;
    }

    // The clients, shared by every thread and reused for every call. A client
    // is fixed by what its handler checks: plain or https, the trust anchors,
    // the host the name check expects, and the client certificate. The key is
    // a digest of those, so no key material is kept as a dictionary key. The
    // cache is bounded: past the cap it is emptied (a client in use is not
    // disposed, and is collected once its requests end). Pooled connections
    // are recycled every two minutes, so a DNS change is seen.
    internal const int MaxCachedClients = 64;
    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, HttpClient> Clients = new(StringComparer.Ordinal);

    static HttpClient ClientFor(string rawUrl, bool plain, TlsOptions? tls, string code)
    {
        var anchored = !plain && tls != null && tls.Ca.Length > 0;
        var host = anchored ? HostOf(rawUrl) : "";
        var identity = tls != null && tls.Cert.Length > 0 && tls.Key.Length > 0;
        var material = (plain ? "p" : "s") + "\n" + host + "\n" + (anchored ? tls!.Ca : "") + "\n" + (identity ? tls!.Cert + "\n" + tls.Key : "");
        var key = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material)));
        if (Clients.TryGetValue(key, out var kept)) return kept;
        var built = Build(rawUrl, plain, anchored, host, identity ? tls : null, tls, code);
        if (Clients.Count >= MaxCachedClients) Clients.Clear();
        var winner = Clients.GetOrAdd(key, built);
        if (!ReferenceEquals(winner, built)) built.Dispose();
        return winner;
    }

    static HttpClient Build(string rawUrl, bool plain, bool anchored, string host, TlsOptions? identity, TlsOptions? tls, string code)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            // Redirects to plain http are never followed. .NET never follows an
            // https URL to plain http (its 3xx is the answer), and a plain (so
            // loopback) URL is not followed at all, so a redirect cannot carry the
            // request off this machine in the clear. None of these protocols needs
            // a redirect from a loopback http endpoint.
            AllowAutoRedirect = !plain,
        };
        handler.SslOptions.EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13;
        if (anchored)
        {
            X509Certificate2Collection ca;
            try { ca = TrustStore(tls!.Ca); }
            catch { throw new SamlException(code, rawUrl + ": the CA certificate cannot be read"); }
            handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, _, errors) => Accept(cert, errors, ca, host);
        }
        if (identity != null)
        {
            try
            {
                using var leaf = X509Certificate2.CreateFromPem(identity.Cert, identity.Key);
                handler.SslOptions.ClientCertificates = new X509CertificateCollection { X509CertificateLoader.LoadPkcs12(leaf.Export(X509ContentType.Pfx), null) };
            }
            catch (Exception ex)
            {
                throw new SamlException(code, rawUrl + ": " + ex.Message, ex);
            }
        }
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
    }

    // Throws unless a plain http URL names a loopback host: 127.0.0.0/8, ::1
    // or the name localhost. Userinfo is never loopback, so
    // "http://localhost:80@host/" cannot pass as localhost. The message names
    // the scheme and host[:port] only: never userinfo, path or query.
    internal static void RefusePlainHttpOffLoopback(string rawUrl, string code)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
            throw new SamlException(code, "an http:// URL that cannot be parsed is refused");
        var authority = rawUrl[7..];
        var end = authority.IndexOfAny(new[] { '/', '?', '#' });
        if (end >= 0) authority = authority[..end];
        if (!authority.Contains('@') && uri.UserInfo.Length == 0 && IsLoopbackHost(uri)) return;
        throw new SamlException(code, "http://" + uri.Authority + " is refused: plain http is allowed only to a loopback host (127.0.0.0/8, ::1, localhost); use https");
    }

    internal static bool IsLoopbackHost(Uri uri)
    {
        switch (uri.HostNameType)
        {
            case UriHostNameType.Dns:
                return string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase);
            case UriHostNameType.IPv4:
                return IPAddress.TryParse(uri.Host, out var v4) && v4.GetAddressBytes()[0] == 127;
            case UriHostNameType.IPv6:
                return IPAddress.TryParse(uri.Host.Trim('[', ']'), out var v6) && v6.Equals(IPAddress.IPv6Loopback);
            default:
                return false;
        }
    }

    // tls.Ca may be one certificate or a whole trust chain: iya-sts publishes its
    // listener chain (leaf, TLS issuing CA, intermediate, root) and the setup
    // script saves all of it. Every PEM block is read (CreateFromPem reads only
    // the first, the leaf). The self-signed ones are the trust anchors and the
    // rest are intermediates the chain may be built through. A file with no
    // self-signed certificate keeps the old meaning: every certificate in it is
    // an anchor.
    internal static X509Certificate2Collection TrustStore(string pem)
    {
        var all = new X509Certificate2Collection();
        all.ImportFromPem(pem);
        if (all.Count == 0) throw new CryptographicException("no certificate");
        return all;
    }

    static bool SelfSigned(X509Certificate2 cert) => cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData);

    // The callback replaces the platform's whole decision, the name check
    // included, so it makes that check itself: a certificate that chains to the
    // configured anchors but names another host is refused. An IP literal must
    // match an IP address SAN.
    internal static bool Accept(X509Certificate? cert, SslPolicyErrors errors, X509Certificate2Collection ca, string host)
    {
        if (cert == null) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
        using var leaf = new X509Certificate2(cert);
        if (!NameMatches(leaf, host)) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        var anchors = ca.Where(SelfSigned).ToList();
        if (anchors.Count == 0) anchors = ca.ToList();
        foreach (var item in ca)
        {
            if (anchors.Contains(item)) chain.ChainPolicy.CustomTrustStore.Add(item);
            else chain.ChainPolicy.ExtraStore.Add(item);
        }
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return chain.Build(leaf);
    }

    internal static string HostOf(string url)
    {
        var host = new Uri(url).IdnHost;
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        return host;
    }

    internal static bool NameMatches(X509Certificate2 leaf, string host)
    {
        if (string.IsNullOrEmpty(host)) return false;
        try { return leaf.MatchesHostname(host, allowWildcards: true, allowCommonName: false); }
        catch { return false; }
    }
}
