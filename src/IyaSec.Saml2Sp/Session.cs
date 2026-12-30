// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.Saml;

public sealed class SessionRecord
{
    public string LocalId { get; init; } = "";
    public string Person { get; init; } = "";
    public string Email { get; init; } = "";
    public string IdpSession { get; init; } = "";
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>Names no person, address or session.</summary>
    public override string ToString() => "SessionRecord([redacted])";
}

/// <summary>
/// The sessions the Shared Signals receiver tracks. Each record is sealed (AES-256-GCM,
/// <see cref="TokenCacheEnvelope"/>) under a random key held only in this process's memory, and
/// kept under the HMAC-SHA-256 of its local id; the person, address and IdP session it is found
/// by are kept only as HMACs, so a lookup hashes what it is asked for. A record is live until its
/// <c>SessionNotOnOrAfter</c>, and never longer than <see cref="TokenCacheOptions.AbsoluteLifetime"/>
/// (30 days by default, <c>0</c> for no cap), checked at read: set that cap to at least the
/// application's own session lifetime, or a session without <c>SessionNotOnOrAfter</c> stops being
/// found by a Shared Signals event while the application still honours it. A record that expires
/// or that the bound drops (an expired one first, otherwise the oldest added) is raised on <see cref="Dropped"/>, which the
/// receiver turns into a Remove Subject as <see cref="SignalsReceiver.Untrack"/> does.
/// </summary>
public sealed class MemorySessionIndex
{
    sealed class Held
    {
        public string Sealed = "";
        public string Person = "";
        public string Email = "";
        public string IdpSession = "";
        public long Until;
        // When this index first tracked the session (Unix ms): an event
        // ends only sessions tracked at or before its cut-off.
        public long Tracked;
        public LinkedListNode<string>? Node;
    }

    const string Space = "saml-session-index";
    readonly object _gate = new();
    readonly Dictionary<string, Held> _sessions = new(StringComparer.Ordinal);
    // The order sessions were added in: the bound drops the head, and a
    // removal unlinks its node, both in constant time.
    readonly LinkedList<string> _order = new();
    // The sessions with an expiry, earliest first (an item whose session has
    // gone or changed is stale and skipped): the bound drops an expired
    // session before a live one.
    readonly PriorityQueue<(string Slot, long Until), long> _expiring = new();
    // How many sessions each hashed person and hashed address has, so "has
    // this person another session?" costs nothing.
    readonly Dictionary<string, int> _people = new(StringComparer.Ordinal);
    readonly Dictionary<string, int> _emails = new(StringComparer.Ordinal);
    readonly int _max;
    readonly TokenCacheOptions _options;
    readonly MemoryCacheKeyProvider _keys = new();

    public const string DefaultSubjectAttribute = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";

    static readonly string[] MailAttributes =
    {
        "urn:oid:0.9.2342.19200300.100.1.3",
        "mail",
        "email",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    };

    const string EmailNameId = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

    public MemorySessionIndex(int maxEntries = 0) : this(maxEntries, null) { }

    /// <summary>An index of at most <paramref name="maxEntries"/> sessions, with this absolute lifetime cap.</summary>
    public MemorySessionIndex(int maxEntries, TokenCacheOptions? options)
    {
        _max = maxEntries <= 0 ? 100000 : maxEntries;
        _options = options ?? new TokenCacheOptions();
    }

    /// <summary>
    /// Raised, outside the index's lock, with each record that expired or that the bound dropped
    /// (never for <see cref="Remove"/> or <see cref="Take"/>).
    /// </summary>
    public event Action<SessionRecord>? Dropped;

    // A test's clock for the first-tracked time; null is the real one.
    internal Func<long>? TrackClock { get; set; }

    public void Add(SessionRecord session)
    {
        var email = session.Email.ToLowerInvariant();
        var slot = Hash(session.LocalId);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var until = long.MaxValue;
        if (session.ExpiresAt != null) until = session.ExpiresAt.Value.ToUnixTimeMilliseconds();
        if (_options.AbsoluteLifetime > TimeSpan.Zero) until = Math.Min(until, now + (long)_options.AbsoluteLifetime.TotalMilliseconds);
        var held = new Held
        {
            Sealed = Seal(slot, session.LocalId, session.Person, email, session.IdpSession, session.ExpiresAt),
            Person = session.Person.Length == 0 ? "" : Hash("p\0" + session.Person),
            Email = email.Length == 0 ? "" : Hash("e\0" + email),
            IdpSession = session.IdpSession.Length == 0 ? "" : Hash("i\0" + session.IdpSession),
            Until = until,
            Tracked = TrackClock?.Invoke() ?? now,
        };
        var dropped = new List<(string Slot, string Sealed)>();
        lock (_gate)
        {
            if (_sessions.TryGetValue(slot, out var previous))
            {
                held.Node = previous.Node;
                // The first-tracked time survives a re-add of the same sign-in
                // (the same person and provider session); a local id reused
                // for another sign-in is tracked from now.
                if (previous.Person == held.Person && previous.IdpSession == held.IdpSession) held.Tracked = previous.Tracked;
                Count(previous, -1);
            }
            else
            {
                while (_sessions.Count >= _max && Victim(now) is { } victim)
                {
                    if (_sessions.TryGetValue(victim, out var gone)) dropped.Add((victim, gone.Sealed));
                    Drop(victim);
                }
                held.Node = _order.AddLast(slot);
            }
            _sessions[slot] = held;
            Count(held, 1);
            if (until != long.MaxValue) _expiring.Enqueue((slot, until), until);
            if (_expiring.Count > 2 * _sessions.Count + 1024) Reindex();
        }
        Raise(dropped);
    }

    // What the bound drops: the session that expired first, when one has;
    // otherwise the oldest added. Under _gate.
    string? Victim(long now)
    {
        while (_expiring.TryPeek(out var item, out _))
        {
            if (!_sessions.TryGetValue(item.Slot, out var held) || held.Until != item.Until)
            {
                _expiring.Dequeue();
                continue;
            }
            if (item.Until <= now)
            {
                _expiring.Dequeue();
                return item.Slot;
            }
            break;
        }
        return _order.First?.Value;
    }

    void Reindex()
    {
        _expiring.Clear();
        foreach (var (slot, held) in _sessions)
        {
            if (held.Until != long.MaxValue) _expiring.Enqueue((slot, held.Until), held.Until);
        }
    }

    void Count(Held held, int by)
    {
        Bump(_people, held.Person, by);
        Bump(_emails, held.Email, by);
    }

    static void Bump(Dictionary<string, int> counts, string key, int by)
    {
        if (key.Length == 0) return;
        var next = counts.GetValueOrDefault(key) + by;
        if (next <= 0) counts.Remove(key);
        else counts[key] = next;
    }

    /// <summary>Whether the index holds a session of this person (an expired one not yet dropped counts).</summary>
    internal bool HoldsPerson(string person)
    {
        var key = Hash("p\0" + person);
        lock (_gate) return _people.ContainsKey(key);
    }

    /// <summary>Whether the index holds a session for this address (an expired one not yet dropped counts).</summary>
    internal bool HoldsEmail(string email)
    {
        var key = Hash("e\0" + email.ToLowerInvariant());
        lock (_gate) return _emails.ContainsKey(key);
    }

    public void Remove(string localId)
    {
        var slot = Hash(localId);
        lock (_gate) Drop(slot);
    }

    public SessionRecord? Take(string localId)
    {
        var slot = Hash(localId);
        Held? found;
        lock (_gate)
        {
            if (!_sessions.TryGetValue(slot, out found)) return null;
            Drop(slot);
        }
        return Open(slot, found.Sealed);
    }

    /// <summary>
    /// Takes the session only while the index still tracks it from at or
    /// before <paramref name="cutoffMs"/>: false when the local id now holds a
    /// sign-in tracked after it (re-added since it was selected), which stays.
    /// True when it was taken, or is no longer held.
    /// </summary>
    internal bool TakeIfTrackedBy(string localId, long cutoffMs, out SessionRecord? taken)
    {
        var slot = Hash(localId);
        Held? found;
        taken = null;
        lock (_gate)
        {
            if (!_sessions.TryGetValue(slot, out found)) return true;
            if (found.Tracked > cutoffMs) return false;
            Drop(slot);
        }
        taken = Open(slot, found.Sealed);
        return true;
    }

    public bool Contains(string? localId)
    {
        if (localId == null) return false;
        var slot = Hash(localId);
        lock (_gate)
        {
            if (!_sessions.TryGetValue(slot, out var found)) return false;
            return found.Until > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        }
    }

    public List<string> ByPerson(string person)
    {
        var wanted = Hash("p\0" + person);
        return Find(session => session.Person == wanted);
    }

    public List<string> ByEmail(string email)
    {
        var wanted = Hash("e\0" + email.ToLowerInvariant());
        return Find(session => session.Email == wanted);
    }

    public List<string> ByIdpSession(string idpSession)
    {
        var wanted = Hash("i\0" + idpSession);
        return Find(session => session.IdpSession == wanted);
    }

    /// <summary>
    /// Every session of the people who own this provider session's sessions, and the provider
    /// session's own sessions (one with no known owner still ends).
    /// </summary>
    internal List<string> ByOwnersOfIdpSession(string idpSession)
    {
        var wanted = Hash("i\0" + idpSession);
        HashSet<string> owners;
        lock (_gate)
        {
            owners = _sessions.Values.Where(held => held.IdpSession == wanted && held.Person.Length > 0).Select(held => held.Person).ToHashSet(StringComparer.Ordinal);
        }
        // The provider session's own sessions too, whether or not an owner is known.
        if (owners.Count == 0) return Find(session => session.IdpSession == wanted);
        return Find(session => session.IdpSession == wanted || owners.Contains(session.Person));
    }

    /// <summary>When the index first tracked this session (Unix ms), or null when it holds none.</summary>
    internal long? TrackedAt(string localId)
    {
        var slot = Hash(localId);
        lock (_gate) return _sessions.TryGetValue(slot, out var held) ? held.Tracked : null;
    }

    public static SessionRecord TrackedFrom(string localId, SamlLogin login, string? subjectAttribute, DateTimeOffset? expiresAt)
    {
        var attribute = string.IsNullOrEmpty(subjectAttribute) ? DefaultSubjectAttribute : subjectAttribute;
        var person = login.Attributes.TryGetValue(attribute, out var people) && people.Count > 0 ? people[0] : "";
        var email = "";
        foreach (var name in MailAttributes)
        {
            if (login.Attributes.TryGetValue(name, out var values) && values.Count > 0 && values[0].Length > 0)
            {
                email = values[0];
                break;
            }
        }
        if (email.Length == 0 && login.NameIdFormat == EmailNameId) email = login.NameId;
        return new SessionRecord
        {
            LocalId = localId,
            Person = person,
            Email = email,
            IdpSession = login.SessionIndex,
            ExpiresAt = expiresAt ?? login.SessionNotOnOrAfter,
        };
    }

    void Drop(string slot)
    {
        if (!_sessions.Remove(slot, out var held)) return;
        if (held.Node != null) _order.Remove(held.Node);
        Count(held, -1);
    }

    void Raise(List<(string Slot, string Sealed)> dropped)
    {
        var handler = Dropped;
        if (handler == null) return;
        foreach (var (slot, sealedRecord) in dropped)
        {
            if (Open(slot, sealedRecord) is { } record) handler(record);
        }
    }

    // The matches are opened (one decryption each) to give back their local
    // ids; the others are compared by hash only.
    List<string> Find(Func<Held, bool> match)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var matched = new List<(string Slot, string Sealed)>();
        var dropped = new List<(string Slot, string Sealed)>();
        lock (_gate)
        {
            for (var node = _order.First; node != null;)
            {
                var next = node.Next;
                if (_sessions.TryGetValue(node.Value, out var value))
                {
                    if (value.Until <= now)
                    {
                        dropped.Add((node.Value, value.Sealed));
                        Drop(node.Value);
                    }
                    else if (match(value))
                    {
                        matched.Add((node.Value, value.Sealed));
                    }
                }
                node = next;
            }
        }
        Raise(dropped);
        var found = new List<string>();
        foreach (var (slot, sealedRecord) in matched)
        {
            if (Open(slot, sealedRecord) is { } record) found.Add(record.LocalId);
        }
        return found;
    }

    string Hash(string value) => TokenCacheSlots.Session(_keys, value);

    string Seal(string slot, string localId, string person, string email, string idpSession, DateTimeOffset? expiresAt)
    {
        var doc = new System.Text.Json.Nodes.JsonObject
        {
            ["l"] = localId, ["p"] = person, ["e"] = email, ["i"] = idpSession,
        };
        if (expiresAt != null) doc["x"] = expiresAt.Value.ToUnixTimeMilliseconds();
        var plain = System.Text.Encoding.UTF8.GetBytes(doc.ToJsonString());
        try
        {
            return TokenCacheEnvelope.Seal(_keys, Space, slot, plain);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
        }
    }

    SessionRecord? Open(string slot, string sealedRecord)
    {
        var plain = TokenCacheEnvelope.Open(_keys, Space, slot, sealedRecord);
        if (plain == null) return null;
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(plain) is not System.Text.Json.Nodes.JsonObject doc) return null;
            DateTimeOffset? expires = doc["x"] is { } x ? DateTimeOffset.FromUnixTimeMilliseconds(x.GetValue<long>()) : null;
            return new SessionRecord
            {
                LocalId = doc["l"]?.GetValue<string>() ?? "",
                Person = doc["p"]?.GetValue<string>() ?? "",
                Email = doc["e"]?.GetValue<string>() ?? "",
                IdpSession = doc["i"]?.GetValue<string>() ?? "",
                ExpiresAt = expires,
            };
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Says how many sessions, never whose.</summary>
    public override string ToString()
    {
        lock (_gate) return "MemorySessionIndex(" + _sessions.Count + " sessions)";
    }
}
