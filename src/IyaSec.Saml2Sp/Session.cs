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
/// or that the bound drops (the oldest added first) is raised on <see cref="Dropped"/>, which the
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
        public LinkedListNode<string>? Node;
    }

    const string Space = "saml-session-index";
    readonly object _gate = new();
    readonly Dictionary<string, Held> _sessions = new(StringComparer.Ordinal);
    // The order sessions were added in: the bound drops the head, and a
    // removal unlinks its node, both in constant time.
    readonly LinkedList<string> _order = new();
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
        };
        var dropped = new List<(string Slot, string Sealed)>();
        lock (_gate)
        {
            if (_sessions.TryGetValue(slot, out var previous))
            {
                held.Node = previous.Node;
            }
            else
            {
                while (_sessions.Count >= _max && _order.First is { } oldest)
                {
                    if (_sessions.TryGetValue(oldest.Value, out var gone)) dropped.Add((oldest.Value, gone.Sealed));
                    Drop(oldest.Value);
                }
                held.Node = _order.AddLast(slot);
            }
            _sessions[slot] = held;
        }
        Raise(dropped);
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
