<!-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC -->
<!-- SPDX-License-Identifier: MIT -->

# Session and replay state

The service provider holds no tokens: `Acs` returns the `SamlLogin` and the application keeps its own session. What the library itself holds is the **session index** of the Shared Signals receiver (`MemorySessionIndex`: for each tracked local session, the person, email address and IdP `SessionIndex` an event may name) and the **replay cache** (`IReplayCache`: the assertions already accepted, until they expire). This page lists how that state is protected, with every default.

**A fresh install needs nothing new**: everything below that is on works without an external service, package, key or setting.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Encrypted session index entries | **on**: each record sealed with AES-256-GCM (`System.Security.Cryptography.AesGcm`, 16-byte tag, a fresh 12-byte nonce per write) under a random 32-byte key generated with the index, held only in its memory (pinned, never exported, never logged) | none needed |
| Hashed keys | **on**: a record is kept under HMAC-SHA-256 of its local id, and the person, address and IdP session it is found by only as HMACs (a lookup hashes what it is asked for); the replay cache is given SHA-256 of the issuer and the assertion id | none |
| Lifetime of a tracked session | **on**: until its `SessionNotOnOrAfter`, as before, and never longer than 30 days, checked at read | `new MemorySessionIndex(max, new TokenCacheOptions { AbsoluteLifetime = … })` (`TimeSpan.Zero` for no cap) |
| Redaction in `ToString` | **on**: `SessionRecord` and `MemorySessionIndex` name no person, address or session | none |
| Wiping of key and plaintext buffers | **on** | none |
| Removal on Shared Signals events | unchanged: the receiver ends the tracked sessions an event names through `onEnd`, and drops them from the index | `WithEndOn` |
| Process hardening (core dumps off, locked key pages) | **off** | `TokenCacheHardening.DisableCoreDumps()`, `new MemoryCacheKeyProvider(lockMemory: true)` |

## The session index

Each record is the envelope `{"v":1,"kid":"…","nonce":"…","ct":"…"}` of `TokenCacheEnvelope` (in `TokenCache.cs`, the same file in the four C# libraries), its additional authenticated data the UTF-8 of `iya-token-cache/v1`, the namespace `saml-session-index`, the hashed key and the key id, each preceded by its four-byte big-endian length. A lookup by person, address or IdP session compares hashes and opens only the records that match, to give back their local ids; `Take` opens the one it removes. The index is per process, as before.

## The replay cache

`CheckAndRecord` is given `TokenCacheSlots.Sha256(issuer + " " + assertionId)` instead of the raw pair. The key is the same in every process, so an application's shared cache works as before; there is nothing in an entry to encrypt. **Upgrading changes the keys**: while old and new processes run side by side, an assertion accepted by one is not recognised by the other until it expires (its lifetime is minutes).

## Not applicable here

* Key providers for a shared store, and the string-level `ITokenCacheStore`: the session index is in memory only, and the replay cache stores no content. They are in `TokenCache.cs` for the libraries that cache sessions.
* Idle timeouts, compare-and-set write-back, refresh and DPoP: the library caches no session and holds no token.

## Process hardening (opt-in)

The library never changes the host process by itself. `TokenCacheHardening.DisableCoreDumps()` turns core dumps off (Linux `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, 0)`; macOS `setrlimit`; nothing on Windows) and returns whether it could.
