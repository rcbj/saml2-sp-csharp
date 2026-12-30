<!-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC -->
<!-- SPDX-License-Identifier: MIT -->

# Session and replay state

The service provider holds no tokens: `Acs` returns the `SamlLogin` and the application keeps its own session. What the library itself holds is the **session index** of the Shared Signals receiver (`MemorySessionIndex`: for each tracked local session, the person, email address and IdP `SessionIndex` an event may name) and the **replay cache** (`IReplayCache`: the assertions already accepted, until they expire). This page lists how that state is protected, with every default.

**An email address is trusted as the identity provider asserts it.** SAML and WS-Federation attributes carry no `email_verified`, so address-only events are matched against the asserted address: an email attribute (or an email-format NameID) in an assertion this library has verified. An application that does not trust its identity provider's addresses should name people by subject instead.

## Which sessions an event ends

1. Only session-revoked narrows to the provider session its subject names.
2. Any other ending event names a person (an `iss_sub` subject, or a bare `opaque` id: the person's subject, never a session) and ends every session of that person.
3. An event naming only an address ends the sessions whose asserted address it is.
4. A late event keeps a newer sign-in: it ends only sessions the index tracked at or before `min(iat, arrival) + 60 s`. A missing, non-numeric or out-of-range `iat` counts as the arrival; a SET whose `iat` is a number the token library cannot read is refused as malformed. Each event that keeps a session this way logs one line with the count.
5. An account-wide event whose subject names only a provider session ends every session of the people who own that provider session's sessions, and that provider session's own sessions.

**A fresh install needs nothing new**: everything below that is on works without an external service, package, key or setting.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Encrypted session index entries | **on**: each record sealed with AES-256-GCM (`System.Security.Cryptography.AesGcm`, 16-byte tag, a fresh 12-byte nonce per write) under a random 32-byte key generated with the index, held only in its memory (pinned, never exported, never logged) | none needed |
| Hashed keys | **on**: a record is kept under HMAC-SHA-256 of its local id, and the person, address and IdP session it is found by only as HMACs (a lookup hashes what it is asked for); the replay cache is given SHA-256 of the issuer and the assertion id | none |
| Lifetime of a tracked session | **on**: until its `SessionNotOnOrAfter`, as before, and never longer than 30 days, checked at read; a session that expires (or that the bound of 100,000 drops, oldest added first) is sent to the transmitter as a Remove Subject, as `Untrack` does | `new MemorySessionIndex(max, new TokenCacheOptions { AbsoluteLifetime = … })` (`TimeSpan.Zero` for no cap). **Set it to at least your application's own session lifetime** (see below) |
| Redaction in `ToString` | **on**: `SessionRecord` and `MemorySessionIndex` name no person, address or session | none |
| Wiping of key and plaintext buffers | **on** | none |
| Removal on Shared Signals events | unchanged: the receiver ends the tracked sessions an event names through `onEnd`, and drops them from the index | `WithEndOn` |
| Process hardening (core dumps off, locked key pages) | **off** | `TokenCacheHardening.DisableCoreDumps()`, `new MemoryCacheKeyProvider(lockMemory: true)` |

## The session index

Each record is the envelope `{"v":1,"kid":"…","nonce":"…","ct":"…"}` of `TokenCacheEnvelope` (in `TokenCache.cs`, the same file in the four C# libraries), its additional authenticated data the UTF-8 of `iya-token-cache/v1`, the namespace `saml-session-index`, the hashed key and the key id, each preceded by its four-byte big-endian length. A lookup by person, address or IdP session compares hashes and opens only the records that match, to give back their local ids; `Take` opens the one it removes. The index is per process, as before. Adding and removing a record take constant time; the bound drops the oldest record added.

**The absolute lifetime must be at least your application's session lifetime.** A session whose assertion carries no `SessionNotOnOrAfter` is tracked for at most `AbsoluteLifetime` (30 days by default). If the application keeps honouring that session longer, a Shared Signals event that names its person after day 30 finds nothing to end. Raise the cap (or set `TimeSpan.Zero`) when your sessions can last longer.

**A session that leaves the index on its own leaves the stream too.** When a record expires, or the bound drops it, the index raises `MemorySessionIndex.Dropped`; the receiver subscribes and, when the person or address has no other tracked session, queues the Remove Subject call that `Untrack` would have sent. No timer runs: expiry is noticed at the next lookup or add. The call is queued and sent at the next poll. Whether the person or address has another session is a count kept per hashed person and per hashed address, not a scan, and a removal decides it in one step with the tracking of a new session, so a Remove Subject is never sent after the Add Subject of a session tracked meanwhile. At its bound the index drops an expired session first, otherwise the oldest added.

## The replay cache

`CheckAndRecord` is given `TokenCacheSlots.Sha256(issuer + " " + assertionId)` instead of the raw pair. The key is the same in every process, so an application's shared cache works as before; there is nothing in an entry to encrypt.

**Upgrading changes the keys.** Two consequences:

* **A persistent `IReplayCache` kept across the upgrade accepts a pre-upgrade assertion once more**: an assertion recorded under its raw id before the upgrade is looked up under its hash after it, and is not found. The window is the assertion's own lifetime (minutes). To close it, keep the old processes stopped, or the new ones out of traffic, until the assertions accepted before the upgrade have expired; the same holds while old and new processes run side by side.
* **A custom `IReplayCache` now receives a hash** (43 base64url characters) as its `assertionId`, not the assertion's ID. One that parses, logs or limits the length of that value should be checked.

## Not applicable here

* Key providers for a shared store, and the string-level `ITokenCacheStore`: the session index is in memory only, and the replay cache stores no content. They are in `TokenCache.cs` for the libraries that cache sessions.
* Idle timeouts, compare-and-set write-back, refresh and DPoP: the library caches no session and holds no token.

## Process hardening (opt-in)

The library never changes the host process by itself. `TokenCacheHardening.DisableCoreDumps()` turns core dumps off (Linux `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, 0)`; macOS `setrlimit`; nothing on Windows) and returns whether it could. **It cannot be undone**: it lowers the hard `RLIMIT_CORE` limit to 0 as well, which an unprivileged process cannot raise again, and child processes inherit it.

**The replay cache during an upgrade.** The cache is keyed by `SHA-256(issuer + " " + assertion id)`; earlier versions used that string unhashed. While `ServiceProvider.LegacyReplayKeys` is on (the default), each accepted assertion is checked and recorded under both keys, so in a cache shared by processes of both versions an assertion accepted by either is refused by both. Turn it off once every process runs this version and the older entries have expired.

**The receiver ends the sessions before it calls the application.** For an event that ends sessions, the library removes them from its index first and then calls `onEndSessions`; a callback that fails is logged, and the event is still acknowledged.
