// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using IyaSec.Saml;
using Xunit;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>The concurrency tests run on their own, so their load slows no timing test elsewhere.</summary>
[CollectionDefinition("Concurrency", DisableParallelization = true)]
public class ConcurrencyCollection
{
}

/// <summary>
/// The concurrency suite: one service provider, one replay cache, one session
/// index and one receiver shared by many request threads, as a web
/// application shares them. Threads start together (a barrier), and each test
/// repeats enough rounds to catch the race it guards, in a few seconds.
/// </summary>
[Collection("Concurrency")]
public class ConcurrencyTests
{
    const int Users = 8;

    static void Together(int count, Action<int> body)
    {
        using var barrier = new Barrier(count);
        var errors = new List<Exception>();
        var threads = Enumerable.Range(0, count).Select(index => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                body(index);
            }
            catch (Exception ex)
            {
                lock (errors) errors.Add(ex);
            }
        }) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(60)), "a thread did not finish"));
        Assert.Empty(errors);
    }

    static string ResponseFor(string user, string inResponseTo)
    {
        var (assertion, _) = World.SignedAssertion(inResponseTo: inResponseTo, nameId: user);
        return World.ResponseXml(inResponseTo: inResponseTo, assertion: assertion, hasAssertion: true);
    }

    [Fact]
    public void Concurrency_users_sign_in_at_once_and_each_gets_their_own_login()
    {
        var sp = World.MustSp();
        var index = new MemorySessionIndex();
        for (var round = 0; round < 3; round++)
        {
            var logins = new SamlLogin[Users];
            Together(Users, k =>
            {
                var request = "_req-" + round + "-" + k;
                logins[k] = World.PostAcs(sp, ResponseFor("user-" + round + "-" + k, request), request, null);
                index.Add(MemorySessionIndex.TrackedFrom("L-" + round + "-" + k, logins[k], null, null));
            });
            for (var k = 0; k < Users; k++)
            {
                Assert.Equal("user-" + round + "-" + k, logins[k].NameId);
                Assert.True(index.Contains("L-" + round + "-" + k));
            }
            Assert.Equal(Users, logins.Select(l => l.AssertionId).Distinct().Count());
            index.Remove("L-" + round + "-0");
            for (var k = 1; k < Users; k++) Assert.True(index.Contains("L-" + round + "-" + k));
        }
    }

    [Fact]
    public void Concurrency_an_assertion_is_accepted_once()
    {
        var sp = World.MustSp();
        for (var round = 0; round < 20; round++)
        {
            var request = "_once-" + round;
            var xml = ResponseFor("replayed-user", request);
            var won = 0;
            var replayed = 0;
            Together(Users, _ =>
            {
                try
                {
                    World.PostAcs(sp, xml, request, null);
                    Interlocked.Increment(ref won);
                }
                catch (SamlException ex) when (ex.Code == "replay")
                {
                    Interlocked.Increment(ref replayed);
                }
            });
            Assert.Equal(1, won);
            Assert.Equal(Users - 1, replayed);
        }
    }

    [Fact]
    public void Concurrency_the_memory_replay_cache_records_each_id_once()
    {
        var cache = new MemoryReplayCache();
        for (var round = 0; round < 50; round++)
        {
            var fresh = 0;
            Together(Users, _ =>
            {
                if (!cache.CheckAndRecord("id-" + round, DateTimeOffset.UtcNow.AddMinutes(5))) Interlocked.Increment(ref fresh);
            });
            Assert.Equal(1, fresh);
        }
    }

    sealed class SharedStore : IReplayCache
    {
        readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _seen = new();
        public int Calls;

        public bool CheckAndRecord(string assertionId, DateTimeOffset expiresAt)
        {
            Interlocked.Increment(ref Calls);
            return !_seen.TryAdd(assertionId, expiresAt);
        }
    }

    [Fact]
    public void Concurrency_a_shared_replay_store_is_used_by_two_service_providers()
    {
        // Two processes behind a load balancer share one store: a response
        // accepted by one is refused by the other.
        var store = new SharedStore();
        var first = ServiceProvider.Create(World.TestConfig(), "", store);
        var second = ServiceProvider.Create(World.TestConfig(), "", store);
        var xml = ResponseFor("shared-user", "_shared");
        var won = 0;
        Together(Users, k =>
        {
            try
            {
                World.PostAcs(k % 2 == 0 ? first : second, xml, "_shared", null);
                Interlocked.Increment(ref won);
            }
            catch (SamlException ex) when (ex.Code == "replay")
            {
            }
        });
        Assert.Equal(1, won);
        // One call per presentation under the hashed key, and the winner's
        // one more under the raw key of earlier versions (LegacyReplayKeys).
        Assert.Equal(Users + 1, store.Calls);
    }

    [Fact]
    public void Concurrency_the_session_index_survives_concurrent_add_remove_find_and_iterate()
    {
        var index = new MemorySessionIndex();
        var lost = 0;
        var until = DateTime.UtcNow.AddMilliseconds(1500);
        Together(Users, k =>
        {
            var i = 0;
            while (DateTime.UtcNow < until)
            {
                if (k % 2 == 0)
                {
                    var mine = "w" + k + "-" + (i % 50);
                    index.Add(new SessionRecord { LocalId = mine, Person = "p" + k, Email = "p" + k + "@x.test", IdpSession = "i" + k + "-" + i });
                    if (!index.ByPerson("p" + k).Contains(mine)) Interlocked.Increment(ref lost);
                    if (i % 3 == 0) index.Remove(mine);
                }
                else
                {
                    index.ByPerson("p" + (k - 1));
                    index.ByEmail("P" + (k - 1) + "@x.test");
                    index.ByIdpSession("i0-" + i);
                    index.Contains("w0-" + (i % 50));
                }
                i++;
            }
        });
        Assert.Equal(0, lost);
    }

    [Fact]
    public void Concurrency_the_back_channel_reuses_one_client_and_answers_async()
    {
        var peers = new System.Collections.Concurrent.ConcurrentDictionary<string, int>();
        using var server = new LoopServer(ctx =>
        {
            peers.AddOrUpdate(ctx.Request.RemoteEndPoint.ToString(), 1, (_, n) => n + 1);
            LoopServer.Write(ctx, 200, "ok", "text/plain");
        });
        var url = server.Origin + "/x";
        // One shared client keeps its connection: twenty calls in a row arrive
        // on one connection (a client per call opens twenty).
        for (var i = 0; i < 20; i++) Assert.Equal(200, HttpSend.Send(url, "GET", new Dictionary<string, string>(), "", null, "metadata").Status);
        Assert.Single(peers);
        Together(Users, _ =>
        {
            for (var i = 0; i < 5; i++) Assert.Equal(200, HttpSend.Send(url, "GET", new Dictionary<string, string>(), "", null, "metadata").Status);
        });
        var answers = Task.WhenAll(Enumerable.Range(0, Users).Select(_ => HttpSend.SendAsync(url, "GET", new Dictionary<string, string>(), "", null, "metadata"))).GetAwaiter().GetResult();
        Assert.All(answers, a => Assert.Equal("ok", a.Body));
    }

    [Fact]
    public async Task Concurrency_async_artifact_resolution_signs_users_in_at_once()
    {
        using var ars = new ArsServer();
        var sp = World.MustSp(null, ars.Url);
        var artifacts = Enumerable.Range(0, Users).Select(k =>
        {
            var artifact = World.ArtifactFor();
            ars.Put(artifact, ResponseFor("artifact-user-" + k, "_art-" + k));
            return artifact;
        }).ToList();
        var logins = await Task.WhenAll(Enumerable.Range(0, Users).Select(k =>
            sp.AcsAsync("POST", "/saml/acs", "SAMLart=" + Uri.EscapeDataString(artifacts[k]), new[] { "_art-" + k })));
        for (var k = 0; k < Users; k++) Assert.Equal("artifact-user-" + k, logins[k].NameId);
        var metadata = await sp.RefreshMetadataAsync();
        Assert.Equal(World.IdpEntity, metadata.EntityId);
    }

    // ---- Shared Signals ----

    static SignalsReceiver Receiver(TxStub stub, Func<IReadOnlyList<string>, SignalEvent, Exception?> onEnd, MemorySessionIndex? index = null) =>
        SignalsReceiver.Create(new ReceiverOptions
        {
            Transmitter = stub.Url,
            PollIntervalMs = 60000,
            SessionIndex = index,
            Log = new SsfTests.QuietLog(),
            OnEndSessions = onEnd,
        });

    static Dictionary<string, object?> Map(params (string Key, object? Value)[] pairs)
    {
        var map = new Dictionary<string, object?>();
        foreach (var (key, value) in pairs) map[key] = value;
        return map;
    }

    [Fact]
    public void Concurrency_a_session_revoked_for_one_user_ends_only_that_users_session()
    {
        using var stub = new TxStub();
        var ended = new List<string>();
        var receiver = Receiver(stub, (ids, _) => { lock (ended) ended.AddRange(ids); return null; });
        receiver.Start();
        try
        {
            Together(Users, k =>
            {
                receiver.Track("L-a" + k, SsfTests.LoginOf("alice", "IDP-A" + k), null);
                receiver.Track("L-b" + k, SsfTests.LoginOf("bob", "IDP-B" + k), null);
            });
            stub.Put(Events.Event["session_revoked"], Map(("format", "complex"), ("user", Map(("format", "iss_sub"), ("iss", stub.Url), ("sub", "urn:uuid:alice"))), ("session", Map(("format", "opaque"), ("id", "IDP-A3")))));
            stub.Put(Events.Event["session_revoked"], Map(("format", "complex"), ("user", Map(("format", "iss_sub"), ("iss", stub.Url), ("sub", "urn:uuid:carol"))), ("session", Map(("format", "opaque"), ("id", "IDP-NOBODY")))));
            receiver.PollOnce();
            Assert.Equal(new[] { "L-a3" }, ended);
            for (var k = 0; k < Users; k++) Assert.True(receiver.SessionIndex.Contains("L-b" + k));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_track_and_untrack_of_one_person_keep_the_index_and_handlers_register_while_polling()
    {
        using var stub = new TxStub();
        var receiver = Receiver(stub, (_, _) => null);
        receiver.Start();
        try
        {
            Together(Users, k =>
            {
                for (var i = 0; i < 40; i++)
                {
                    var local = "T-" + k + "-" + i;
                    receiver.Track(local, SsfTests.LoginOf("dana", "IDP-D" + k + "-" + i), null);
                    if (i % 2 == 0) receiver.Untrack(local);
                    if (k == 0 && i % 10 == 0) receiver.On("*", _ => null);
                    if (k == 1 && i % 10 == 0) receiver.PollOnce();
                }
            });
            Assert.Equal(Users * 20, receiver.SessionIndex.ByPerson("urn:uuid:dana").Count);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_a_stop_during_start_wins()
    {
        using var stub = new TxStub();
        for (var round = 0; round < 3; round++)
        {
            var receiver = Receiver(stub, (_, _) => null);
            using var gate = new ManualResetEventSlim(false);
            stub.DiscoveryEntered.Reset();
            stub.DiscoveryGate = gate;
            var start = Task.Run(receiver.Start);
            Assert.True(stub.DiscoveryEntered.Wait(TimeSpan.FromSeconds(10)), "Start did not reach discovery");
            var stop = Task.Run(receiver.Stop);
            Assert.True(stop.Wait(TimeSpan.FromSeconds(10)), "Stop did not return");
            gate.Set();
            stub.DiscoveryGate = null;
            Assert.True(start.Wait(TimeSpan.FromSeconds(20)));
            Thread.Sleep(50);
            Assert.False(receiver.Running, "a Stop during Start was lost in round " + round);
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_concurrent_starts_create_one_stream_and_stop_ends_polling()
    {
        using var stub = new TxStub();
        for (var round = 0; round < 6; round++)
        {
            var receiver = Receiver(stub, (_, _) => null);
            Together(4, k =>
            {
                if (k == 3)
                {
                    Thread.Sleep(round * 3);
                    receiver.Stop();
                }
                else
                {
                    receiver.Start();
                }
            });
            receiver.Stop();
            Assert.False(receiver.Running);
        }
        Assert.Equal(1, stub.Created);
    }

    [Fact]
    public void Concurrency_poll_while_stopping_raises_nothing_unexpected()
    {
        using var stub = new TxStub();
        var receiver = Receiver(stub, (_, _) => null);
        receiver.Start();
        var polls = Task.Run(() =>
        {
            for (var i = 0; i < 20; i++)
            {
                try
                {
                    receiver.PollOnce();
                }
                catch (SamlException)
                {
                }
            }
        });
        Thread.Sleep(20);
        receiver.Stop();
        Assert.True(polls.Wait(TimeSpan.FromSeconds(20)));
        Assert.Null(polls.Exception);
    }

    // ---- The demo ----

    [Fact]
    public void Concurrency_demo_an_unmatched_session_revoked_ends_only_the_named_persons_sessions()
    {
        var index = new MemorySessionIndex();
        index.Add(MemorySessionIndex.TrackedFrom("L-alice", SsfTests.LoginOf("alice", "assertion-id-1"), null, null));
        index.Add(MemorySessionIndex.TrackedFrom("L-bob", SsfTests.LoginOf("bob", "assertion-id-2"), null, null));
        SignalEvent Revoked(Dictionary<string, string> subject) => new() { Type = Events.Event["session_revoked"], Subject = subject };
        Assert.Equal(new[] { "L-alice" }, DemoEvents.UnmatchedRevocation(Revoked(new() { ["person"] = "urn:uuid:alice", ["idp_session"] = "sign-on-1" }), index));
        Assert.Equal(new[] { "L-bob" }, DemoEvents.UnmatchedRevocation(Revoked(new() { ["email"] = "BOB@example.com" }), index));
        Assert.Empty(DemoEvents.UnmatchedRevocation(Revoked(new() { ["person"] = "urn:uuid:carol" }), index));
        Assert.Empty(DemoEvents.UnmatchedRevocation(Revoked(new()), index));
        var matched = Revoked(new() { ["person"] = "urn:uuid:alice" });
        matched.Sessions.Add("L-alice");
        Assert.Empty(DemoEvents.UnmatchedRevocation(matched, index));
        Assert.Empty(DemoEvents.UnmatchedRevocation(new SignalEvent { Type = Events.Event["credential_change"], Subject = new() { ["person"] = "urn:uuid:alice" } }, index));
    }

    [Fact]
    public void Concurrency_demo_live_events_are_capped()
    {
        var events = new Queue<(string Type, string Jti)>();
        Together(Users, k =>
        {
            for (var i = 0; i < 100; i++)
            {
                lock (events) DemoEvents.Record(events, new SignalEvent { Type = "t", Jti = k + "-" + i });
            }
        });
        Assert.Equal(DemoEvents.MaxLiveEvents, events.Count);
    }

    [Fact]
    public async Task Concurrency_demo_serves_users_in_parallel_and_each_sees_their_own_session()
    {
        var root = RepoRoot();
        var dll = DemoDll(root);
        Assert.True(File.Exists(dll), "the demo was not built at " + dll);
        var dir = Path.Combine(Path.GetTempPath(), "saml-conc-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        try
        {
            var config = World.TestConfig(new Dictionary<string, object?> { ["allowUnsolicited"] = true, ["signals"] = false });
            var configPath = Path.Combine(dir, "saml.json");
            File.WriteAllText(configPath, JsonMaps.Stringify(config));
            var (process, port) = StartDemo(root, dll, configPath);
            try
            {
                using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false }) { Timeout = TimeSpan.FromSeconds(20) };
                var origin = "http://127.0.0.1:" + port;
                // One request holds a handler: a POST whose body never comes.
                using var stalled = new TcpClient("127.0.0.1", port);
                var head = "POST /saml/acs HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\nSAML";
                await stalled.GetStream().WriteAsync(Encoding.ASCII.GetBytes(head));
                await Task.Delay(300);
                var clock = Stopwatch.StartNew();
                var health = await client.GetAsync(origin + "/healthz");
                Assert.Equal(HttpStatusCode.OK, health.StatusCode);
                Assert.True(clock.ElapsedMilliseconds < 5000, "the demo served one request at a time");
                // Eight users sign in at once; each sees only their own session.
                var cookies = await Task.WhenAll(Enumerable.Range(0, Users).Select(async k =>
                {
                    var form = "SAMLResponse=" + Uri.EscapeDataString(Convert.ToBase64String(Encoding.UTF8.GetBytes(ResponseFor("demo-user-" + k, ""))));
                    using var posted = await client.PostAsync(origin + "/saml/acs", new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded"));
                    Assert.Equal(HttpStatusCode.SeeOther, posted.StatusCode);
                    var sid = posted.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]).First(c => c.StartsWith("saml2_sp_csharp_sid=", StringComparison.Ordinal));
                    return sid;
                }));
                Assert.Equal(Users, cookies.Distinct().Count());
                var pages = await Task.WhenAll(Enumerable.Range(0, Users).Select(async k =>
                {
                    using var request = new HttpRequestMessage(HttpMethod.Get, origin + "/");
                    request.Headers.Add("Cookie", cookies[k]);
                    using var page = await client.SendAsync(request);
                    return await page.Content.ReadAsStringAsync();
                }));
                for (var k = 0; k < Users; k++)
                {
                    Assert.Contains("<strong>demo-user-" + k + "</strong>", pages[k]);
                    for (var other = 0; other < Users; other++)
                        if (other != k) Assert.DoesNotContain("<strong>demo-user-" + other + "</strong>", pages[k]);
                }
                // One user's sign-out leaves the others signed in.
                using (var logout = new HttpRequestMessage(HttpMethod.Post, origin + "/logout"))
                {
                    logout.Headers.Add("Cookie", cookies[0]);
                    (await client.SendAsync(logout)).Dispose();
                }
                using (var after = new HttpRequestMessage(HttpMethod.Get, origin + "/"))
                {
                    after.Headers.Add("Cookie", cookies[1]);
                    using var page = await client.SendAsync(after);
                    Assert.Contains("<strong>demo-user-1</strong>", await page.Content.ReadAsStringAsync());
                }
                using (var gone = new HttpRequestMessage(HttpMethod.Get, origin + "/"))
                {
                    gone.Headers.Add("Cookie", cookies[0]);
                    using var page = await client.SendAsync(gone);
                    Assert.DoesNotContain("<strong>demo-user-0</strong>", await page.Content.ReadAsStringAsync());
                }
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(5000);
                }
                process.Dispose();
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    static (Process Process, int Port) StartDemo(string root, string dll, string configPath)
    {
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
            start.Environment["SAML_CONFIG"] = configPath;
            var process = Process.Start(start)!;
            process.OutputDataReceived += (_, _) => { };
            process.BeginOutputReadLine();
            if (WaitHealth(port, process, TimeSpan.FromSeconds(20))) return (process, port);
            last = new InvalidOperationException(process.HasExited ? process.StandardError.ReadToEnd() : "no answer");
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            process.Dispose();
        }
        throw new Xunit.Sdk.XunitException("the demo did not start: " + last?.Message);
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
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        while (DateTime.UtcNow < deadline)
        {
            if (process.HasExited) return false;
            try
            {
                using var response = client.GetAsync("http://127.0.0.1:" + port + "/healthz").GetAwaiter().GetResult();
                if (response.StatusCode == HttpStatusCode.OK) return true;
            }
            catch (Exception)
            {
                // Not listening yet.
            }
            Thread.Sleep(100);
        }
        return false;
    }
}
