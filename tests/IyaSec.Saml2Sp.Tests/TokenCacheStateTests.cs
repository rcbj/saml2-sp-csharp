// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Collections;
using System.Reflection;
using IyaSec.Saml;
using Xunit;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// The service provider's own state (docs/token-cache.md): the session index sealed under hashed
/// keys, the replay cache keyed by a hash, the absolute lifetime, redaction. Every option is off
/// and nothing external is needed.
/// </summary>
public class TokenCacheStateTests
{
    static IDictionary Held(MemorySessionIndex index) =>
        (IDictionary)typeof(MemorySessionIndex).GetField("_sessions", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(index)!;

    // What the index test stores, each of which must appear nowhere it keeps.
    static readonly string[] Plain =
    {
        "local-alice-1", "local-alice-2", "local-bob", "urn:uuid:alice", "urn:uuid:bob",
        "alice@example.com", "bob@example.com", "idp-alice-1", "idp-alice-2", "idp-bob",
    };

    [Fact]
    public void TheSessionIndexIsSealedUnderHashedKeysAndStillFindsEverySession()
    {
        var index = new MemorySessionIndex();
        index.Add(new SessionRecord { LocalId = "local-alice-1", Person = "urn:uuid:alice", Email = "Alice@Example.com", IdpSession = "idp-alice-1" });
        index.Add(new SessionRecord { LocalId = "local-alice-2", Person = "urn:uuid:alice", Email = "alice@example.com", IdpSession = "idp-alice-2" });
        index.Add(new SessionRecord { LocalId = "local-bob", Person = "urn:uuid:bob", Email = "bob@example.com", IdpSession = "idp-bob" });
        foreach (DictionaryEntry entry in Held(index))
        {
            var slot = (string)entry.Key;
            foreach (var plain in Plain) Assert.DoesNotContain(plain, slot, StringComparison.OrdinalIgnoreCase);
            foreach (var field in entry.Value!.GetType().GetFields())
            {
                var text = Convert.ToString(field.GetValue(entry.Value)) ?? "";
                // Each whole identifier stored, never a short piece of one:
                // the hashes and the ciphertext are random base64url, which
                // holds a three-letter run such as "bob" in about one run in
                // three hundred.
                foreach (var plain in Plain)
                    Assert.DoesNotContain(plain, text, StringComparison.OrdinalIgnoreCase);
            }
        }
        Assert.Equal(new[] { "local-alice-1", "local-alice-2" }, index.ByPerson("urn:uuid:alice"));
        Assert.Equal(new[] { "local-alice-1", "local-alice-2" }, index.ByEmail("ALICE@example.com"));
        Assert.Equal(new[] { "local-alice-2" }, index.ByIdpSession("idp-alice-2"));
        Assert.Empty(index.ByPerson("urn:uuid:carol"));
        Assert.True(index.Contains("local-bob"));
        var bob = index.Take("local-bob")!;
        Assert.Equal("urn:uuid:bob", bob.Person);
        Assert.Equal("bob@example.com", bob.Email);
        Assert.Equal("idp-bob", bob.IdpSession);
        Assert.False(index.Contains("local-bob"));
        Assert.Null(index.Take("local-bob"));
        Assert.DoesNotContain("alice", index.ToString());
        Assert.DoesNotContain("bob", bob.ToString());
    }

    [Fact]
    public void ATrackedSessionLivesUntilItsSessionNotOnOrAfterAndNoLongerThanTheCap()
    {
        var index = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.FromMilliseconds(200) });
        index.Add(new SessionRecord { LocalId = "capped", Person = "p" });
        index.Add(new SessionRecord { LocalId = "short", Person = "p", ExpiresAt = DateTimeOffset.UtcNow.AddMilliseconds(-1) });
        Assert.True(index.Contains("capped"));
        Assert.False(index.Contains("short"));
        Thread.Sleep(300);
        Assert.False(index.Contains("capped"));
        Assert.Empty(index.ByPerson("p"));
        var uncapped = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.Zero });
        uncapped.Add(new SessionRecord { LocalId = "kept", Person = "p" });
        Assert.True(uncapped.Contains("kept"));
        Assert.True(new MemorySessionIndex().Contains(null) == false);
    }

    sealed class Recording : IReplayCache
    {
        public readonly List<string> Seen = new();
        readonly MemoryReplayCache inner = new();

        public bool CheckAndRecord(string assertionId, DateTimeOffset expiresAt)
        {
            lock (Seen) Seen.Add(assertionId);
            return inner.CheckAndRecord(assertionId, expiresAt);
        }
    }

    [Fact]
    public void TheReplayCacheIsKeyedByAHashOfTheIssuerAndTheAssertionId()
    {
        var store = new Recording();
        var sp = ServiceProvider.Create(World.TestConfig(), "", store);
        sp.LegacyReplayKeys = false;
        var (assertion, _) = World.SignedAssertion(inResponseTo: "_hashed", nameId: "hashed-user");
        var xml = World.ResponseXml(inResponseTo: "_hashed", assertion: assertion, hasAssertion: true);
        var login = World.PostAcs(sp, xml, "_hashed", null);
        var key = Assert.Single(store.Seen);
        Assert.DoesNotContain(login.AssertionId, key);
        Assert.Equal(TokenCacheSlots.Sha256(login.Issuer + " " + login.AssertionId), key);
        var again = Assert.Throws<SamlException>(() => World.PostAcs(sp, xml, "_hashed", null));
        Assert.Equal("replay", again.Code);
    }

    [Fact]
    public void DuringARollingUpgradeAnAssertionAnEarlierVersionAcceptedIsStillAReplay()
    {
        Assert.True(ServiceProvider.Create(World.TestConfig(), "", new MemoryReplayCache()).LegacyReplayKeys);
        // A process of an earlier version recorded the raw key in the shared cache.
        var (assertion, _) = World.SignedAssertion(inResponseTo: "_legacy", nameId: "legacy-user");
        var xml = World.ResponseXml(inResponseTo: "_legacy", assertion: assertion, hasAssertion: true);
        var probe = new Recording();
        var first = ServiceProvider.Create(World.TestConfig(), "", probe);
        var login = World.PostAcs(first, xml, "_legacy", null);
        var raw = login.Issuer + " " + login.AssertionId;
        // This version records the hashed key, and the raw one so the earlier
        // version refuses it too.
        Assert.Equal(new[] { TokenCacheSlots.Sha256(raw), raw }, probe.Seen);
        var shared = new MemoryReplayCache();
        shared.CheckAndRecord(raw, DateTimeOffset.UtcNow.AddMinutes(10));
        var sp = ServiceProvider.Create(World.TestConfig(), "", shared);
        var again = Assert.Throws<SamlException>(() => World.PostAcs(sp, xml, "_legacy", null));
        Assert.Equal("replay", again.Code);
    }

    [Fact]
    public void ASessionThatExpiresOrIsDroppedLeavesTheStreamAsAnUntrackedOneDoes()
    {
        var index = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.FromMilliseconds(200) });
        var receiver = SignalsReceiver.Create(new ReceiverOptions
        {
            Transmitter = "https://idp.test/ssf",
            SessionIndex = index,
            Log = new SsfTests.QuietLog(),
            OnEndSessions = (_, _) => null,
        });
        receiver.Track("L-erin", SsfTests.LoginOf("erin", "IDP-E"), null);
        Thread.Sleep(300);
        Assert.Empty(index.ByPerson("urn:uuid:erin"));
        Assert.Contains((false, "iss_sub", "urn:uuid:erin"), receiver.SubjectCalls);
        Assert.Contains((false, "email", "erin@example.com"), receiver.SubjectCalls);
        // A later Untrack finds nothing, and sends nothing twice.
        var calls = receiver.SubjectCalls.Count;
        receiver.Untrack("L-erin");
        Assert.Equal(calls, receiver.SubjectCalls.Count);

        // The bound drops the oldest session added, and that leaves the
        // stream too, unless the person has another session.
        var bounded = new MemorySessionIndex(2);
        var second = SignalsReceiver.Create(new ReceiverOptions
        {
            Transmitter = "https://idp.test/ssf",
            SessionIndex = bounded,
            Log = new SsfTests.QuietLog(),
            OnEndSessions = (_, _) => null,
        });
        second.Track("L-f1", SsfTests.LoginOf("fay", "IDP-F1"), null);
        second.Track("L-g1", SsfTests.LoginOf("gus", "IDP-G1"), null);
        second.Track("L-g2", SsfTests.LoginOf("gus", "IDP-G2"), null);
        Assert.False(bounded.Contains("L-f1"));
        Assert.Contains((false, "iss_sub", "urn:uuid:fay"), second.SubjectCalls);
        second.Track("L-h1", SsfTests.LoginOf("hal", "IDP-H1"), null);
        Assert.False(bounded.Contains("L-g1"));
        Assert.DoesNotContain((false, "iss_sub", "urn:uuid:gus"), second.SubjectCalls);
    }

    [Fact]
    public void TheBoundDropsAnExpiredSessionBeforeALiveOne()
    {
        var index = new MemorySessionIndex(2);
        var dropped = new List<string>();
        index.Dropped += record => dropped.Add(record.LocalId);
        index.Add(new SessionRecord { LocalId = "live", Person = "p" });
        index.Add(new SessionRecord { LocalId = "brief", Person = "q", ExpiresAt = DateTimeOffset.UtcNow.AddMilliseconds(50) });
        Thread.Sleep(100);
        index.Add(new SessionRecord { LocalId = "new", Person = "r" });
        Assert.Equal(new[] { "brief" }, dropped);
        Assert.True(index.Contains("live"));
        Assert.True(index.Contains("new"));
    }

    [Fact]
    public void DroppingOneSessionSendsNothingWhileThePersonHasAnother()
    {
        var index = new MemorySessionIndex();
        var receiver = SignalsReceiver.Create(new ReceiverOptions
        {
            Transmitter = "https://idp.test/ssf",
            SessionIndex = index,
            Log = new SsfTests.QuietLog(),
            OnEndSessions = (_, _) => null,
        });
        receiver.Track("L-ivy1", SsfTests.LoginOf("ivy", "IDP-I1"), DateTimeOffset.UtcNow.AddMilliseconds(200));
        receiver.Track("L-ivy2", SsfTests.LoginOf("ivy", "IDP-I2"), null);
        Thread.Sleep(300);
        // L-ivy1 has expired and is dropped at this lookup; L-ivy2 is live.
        Assert.Single(index.ByPerson("urn:uuid:ivy"));
        Assert.DoesNotContain(receiver.SubjectCalls, call => !call.Add);
        receiver.Untrack("L-ivy2");
        Assert.Contains((false, "iss_sub", "urn:uuid:ivy"), receiver.SubjectCalls);
        Assert.Contains((false, "email", "ivy@example.com"), receiver.SubjectCalls);
    }

    [Fact]
    public void Concurrency_a_remove_subject_is_never_queued_after_the_add_of_a_live_session()
    {
        for (var round = 0; round < 200; round++)
        {
            var receiver = SignalsReceiver.Create(new ReceiverOptions
            {
                Transmitter = "https://idp.test/ssf",
                SessionIndex = new MemorySessionIndex(),
                Log = new SsfTests.QuietLog(),
                OnEndSessions = (_, _) => null,
            });
            receiver.Track("L-1", SsfTests.LoginOf("jo", "IDP-J1"), null);
            using var barrier = new Barrier(2);
            var untrack = new Thread(() =>
            {
                barrier.SignalAndWait();
                receiver.Untrack("L-1");
            });
            var track = new Thread(() =>
            {
                barrier.SignalAndWait();
                receiver.Track("L-2", SsfTests.LoginOf("jo", "IDP-J2"), null);
            });
            untrack.Start();
            track.Start();
            untrack.Join();
            track.Join();
            var last = receiver.SubjectCalls.Last(call => call.Kind == "iss_sub" && call.Value == "urn:uuid:jo");
            Assert.True(last.Add, "round " + round + ": Remove Subject queued after the Add of a live session");
        }
    }

    [Fact]
    public void Concurrency_the_session_index_keeps_every_session_added_at_once()
    {
        var index = new MemorySessionIndex();
        const int Threads = 8;
        const int Each = 200;
        using var barrier = new Barrier(Threads);
        var workers = Enumerable.Range(0, Threads).Select(k => new Thread(() =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < Each; i++)
            {
                var local = "L-" + k + "-" + i;
                index.Add(new SessionRecord { LocalId = local, Person = "p" + (k % 2), Email = "e" + k + "@example.com", IdpSession = "S-" + k + "-" + i });
                if (i % 2 == 1) Assert.Equal(local, index.Take(local)!.LocalId);
                if (i % 50 == 0) index.ByPerson("p" + (k % 2));
            }
        })).ToList();
        workers.ForEach(t => t.Start());
        workers.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(60))));
        Assert.Equal(Threads / 2 * Each / 2, index.ByPerson("p0").Count);
        Assert.Equal(Threads / 2 * Each / 2, index.ByPerson("p1").Count);
        for (var k = 0; k < Threads; k++) Assert.Equal(Each / 2, index.ByEmail("e" + k + "@example.com").Count);
        Assert.Equal(new[] { "L-3-4" }, index.ByIdpSession("S-3-4"));
        Assert.Empty(index.ByIdpSession("S-3-5"));
        Assert.Equal(Threads * Each / 2, Held(index).Count);
    }
}
