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
            Assert.DoesNotContain("local", slot);
            foreach (var field in entry.Value!.GetType().GetFields())
            {
                var text = Convert.ToString(field.GetValue(entry.Value)) ?? "";
                Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("bob", text);
                Assert.DoesNotContain("idp-", text);
                Assert.DoesNotContain("local-", text);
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
        var (assertion, _) = World.SignedAssertion(inResponseTo: "_hashed", nameId: "hashed-user");
        var xml = World.ResponseXml(inResponseTo: "_hashed", assertion: assertion, hasAssertion: true);
        var login = World.PostAcs(sp, xml, "_hashed", null);
        var key = Assert.Single(store.Seen);
        Assert.DoesNotContain(login.AssertionId, key);
        Assert.Equal(TokenCacheSlots.Sha256(login.Issuer + " " + login.AssertionId), key);
        var again = Assert.Throws<SamlException>(() => World.PostAcs(sp, xml, "_hashed", null));
        Assert.Equal("replay", again.Code);
    }
}
