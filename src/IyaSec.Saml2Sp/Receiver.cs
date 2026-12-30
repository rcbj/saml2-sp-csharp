// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.Saml;

public interface ISignalLogger
{
    void Info(string message);
    void Warn(string message);
    void Error(string message);
}

public sealed class SignalEvent
{
    public string Type { get; init; } = "";
    public Dictionary<string, object?> Payload { get; init; } = new();
    public Dictionary<string, string> Subject { get; init; } = new();
    public string Jti { get; init; } = "";
    public List<string> Sessions { get; init; } = new();
    public bool Ended { get; set; }
    public object? Iat { get; init; }
    public string? Txn { get; init; }
}

public sealed class ReceiverOptions
{
    public string Transmitter { get; init; } = "";
    public Func<IReadOnlyList<string>, SignalEvent, Exception?>? OnEndSessions { get; init; }
    public TlsOptions? Tls { get; init; }
    public Func<Dictionary<string, string>>? Headers { get; init; }
    public IReadOnlyList<string>? EventsRequested { get; init; }
    public IReadOnlyList<string>? EndOn { get; init; }
    public MemorySessionIndex? SessionIndex { get; init; }
    public string SubjectAttribute { get; init; } = "";
    public string Description { get; init; } = "";
    public int PollIntervalMs { get; init; }
    public int MaxEvents { get; init; }
    public ISignalLogger? Log { get; init; }
}

public sealed class SignalsReceiver
{
    const string PollMethod = "urn:ietf:rfc:8936";

    readonly string _transmitter;
    readonly Func<IReadOnlyList<string>, SignalEvent, Exception?> _onEnd;
    readonly TlsOptions? _tls;
    readonly Func<Dictionary<string, string>>? _headers;
    readonly List<string> _eventsRequested;
    readonly HashSet<string> _endOn;
    readonly MemorySessionIndex _index;
    readonly string _subjectAttribute;
    readonly string _description;
    readonly int _pollIntervalMs;
    readonly int _maxEvents;
    readonly ISignalLogger _log;

    readonly object _mu = new();
    Dictionary<string, object?> _config = new();
    public Dictionary<string, object?> Stream { get; private set; } = new();
    List<Dictionary<string, object?>> _keys = new();
    DateTimeOffset _keysAt;
    List<string> _ack = new();
    Dictionary<string, Dictionary<string, string>> _errs = new();
    readonly Dictionary<string, List<Func<SignalEvent, Exception?>>> _handlers = new();

    const int MaxSubjectCalls = 1000;
    readonly object _trackGate = new();
#if IYA_PEP
    Pep? _pep;
#endif
    bool _addSubjects = true;
    readonly List<(bool Add, string Kind, string Value)> _subjectCalls = new();
    readonly object _subjectLock = new();
    string? _subjectError;
#if IYA_PEP
    string? _pepStream;
#endif

    readonly object _sched = new();
    bool _running;
    // Every Stop bumps the epoch (under _sched). A Start that sees it move
    // while it discovered the stream (a Stop during Start) does not start
    // polling; a second Start while one is under way returns at once.
    int _epoch;
    bool _starting;
    Timer? _timer;
    Flight? _inflight;
    int _busy;
    readonly ManualResetEventSlim _idle = new(true);

    sealed class Flight
    {
        public readonly ManualResetEventSlim Done = new(false);
        public bool More;
        public Exception? Error;
    }

    SignalsReceiver(ReceiverOptions opt)
    {
        _transmitter = opt.Transmitter.TrimEnd('/');
        _onEnd = opt.OnEndSessions!;
        _tls = opt.Tls;
        _headers = opt.Headers;
        _eventsRequested = new List<string>(opt.EventsRequested ?? Events.DefaultEventsRequested());
        _endOn = new HashSet<string>(opt.EndOn ?? Events.DefaultEndingEvents());
        _index = opt.SessionIndex ?? new MemorySessionIndex();
        // A session that expires in the index (or that its bound drops) leaves
        // the stream as an untracked one does.
        _index.Dropped += SubjectsGone;
        _subjectAttribute = opt.SubjectAttribute;
        _description = opt.Description;
        _pollIntervalMs = opt.PollIntervalMs <= 0 ? 5000 : opt.PollIntervalMs;
        _maxEvents = opt.MaxEvents <= 0 ? 50 : opt.MaxEvents;
        _log = opt.Log ?? PrintLogger.Instance;
    }

    public static SignalsReceiver Create(ReceiverOptions opt)
    {
        if (opt.OnEndSessions == null) throw new SamlException("config", "onEndSessions is required");
        if (!opt.Transmitter.StartsWith("http://", StringComparison.Ordinal) && !opt.Transmitter.StartsWith("https://", StringComparison.Ordinal))
            throw new SamlException("config", "transmitter must be an http(s) URL");
        return new SignalsReceiver(opt);
    }

    public MemorySessionIndex SessionIndex => _index;

    public string? SubjectError => _subjectError;

    public static bool AddSubjectsSetting(IReadOnlyDictionary<string, object?>? ssf)
    {
        if (ssf == null || !ssf.ContainsKey("addSubjects") || ssf["addSubjects"] == null) return true;
        if (ssf["addSubjects"] is bool flag) return flag;
        throw new SamlException("config", "ssf.addSubjects must be true or false");
    }

#if IYA_PEP
    public SignalsReceiver UsePep(Pep pep)
    {
        _pep = pep;
        return this;
    }
#endif

    public SignalsReceiver AddSubjects(bool addSubjects)
    {
        _addSubjects = addSubjects;
        return this;
    }

    internal IReadOnlyList<(bool Add, string Kind, string Value)> SubjectCalls
    {
        get
        {
            lock (_subjectLock) return _subjectCalls.ToList();
        }
    }

    public void Track(string localId, SamlLogin login, DateTimeOffset? expiresAt)
    {
        var record = MemorySessionIndex.TrackedFrom(localId, login, _subjectAttribute, expiresAt);
        // The add and its Add Subject calls, and a removal and its decision to
        // send Remove Subject, are one step each under _trackGate: a Remove
        // decided while this person had no session can never be queued after
        // the Add of a session tracked meanwhile.
        lock (_trackGate)
        {
            _index.Add(record);
            if (!_addSubjects) return;
            foreach (var (kind, value) in Identifiers(record)) QueueSubject(true, kind, value);
        }
    }

    public void Untrack(string localId) => Forget(localId);

    public SignalsReceiver On(string eventType, Func<SignalEvent, Exception?> handler)
    {
        lock (_mu)
        {
            if (!_handlers.TryGetValue(eventType, out var list)) _handlers[eventType] = list = new List<Func<SignalEvent, Exception?>>();
            list.Add(handler);
        }
        return this;
    }

    /// <summary>
    /// Discovers the transmitter, creates or finds the stream, and starts
    /// polling. Safe from several threads: one starts, the others return. A
    /// <see cref="Stop"/> while this runs wins, and polling does not start.
    /// </summary>
    /// <summary>Whether the receiver is polling.</summary>
    public bool Running
    {
        get
        {
            lock (_sched) return _running;
        }
    }

    public void Start()
    {
        int mine;
        lock (_sched)
        {
            if (_running || _starting) return;
            _starting = true;
            mine = _epoch;
        }
        try
        {
            StartAs(mine);
        }
        finally
        {
            lock (_sched) _starting = false;
        }
    }

    void StartAs(int mine)
    {
        ArmPep();
        var config = Discover();
        lock (_mu) _config = config;
        Jwks(true);
        var stream = EnsureStream();
        lock (_mu) Stream = stream;
        ReportStreamAtStart();
        var delivery = AsObject(stream.TryGetValue("delivery", out var deliveryRaw) ? deliveryRaw : null);
        if (delivery == null || Text(delivery, "endpoint_url").Length == 0)
            throw new SamlException("ssf", "the stream has no poll endpoint_url");
        lock (_sched)
        {
            if (_running || _epoch != mine) return;
            _running = true;
        }
        QueueApplicationSubject();
        var delivered = AsList(stream.TryGetValue("events_delivered", out var deliveredRaw) ? deliveredRaw : null);
        _log.Info("ssf: polling stream " + Text(stream, "stream_id") + " at " + Text(delivery, "endpoint_url") + ", delivering " + (delivered?.Count ?? 0) + " event type(s)");
        Iteration();
    }

    public void Stop()
    {
        lock (_sched)
        {
            _epoch++;
            _running = false;
            _timer?.Dispose();
            _timer = null;
        }
        _idle.Wait();
        ReportPepStream(false);
    }

    public bool PollOnce()
    {
        Flight? waiting = null;
        Flight? mine = null;
        lock (_sched)
        {
            if (_inflight != null) waiting = _inflight;
            else
            {
                mine = new Flight();
                _inflight = mine;
            }
        }
        if (waiting != null)
        {
            waiting.Done.Wait();
            if (waiting.Error != null) throw waiting.Error;
            return waiting.More;
        }
        try
        {
            var more = PollNow();
            mine!.More = more;
            ReportPepStream(true);
            return more;
        }
        catch (Exception ex)
        {
            mine!.Error = ex;
            ReportPepStream(false);
            throw;
        }
        finally
        {
            lock (_sched)
            {
                _inflight = null;
                mine!.Done.Set();
            }
        }
    }

    void Iteration()
    {
        lock (_sched)
        {
            if (!_running) return;
            if (Interlocked.Increment(ref _busy) == 1) _idle.Reset();
        }
        try
        {
            var delay = _pollIntervalMs;
            try
            {
                if (PollOnce()) delay = 0;
            }
            catch (Exception ex)
            {
                _log.Warn("ssf: poll failed: " + ex.Message);
                delay = Math.Min(_pollIntervalMs * 4, 60000);
            }
            lock (_sched)
            {
                if (!_running) return;
                _timer?.Dispose();
                _timer = new Timer(_ => Iteration(), null, delay, Timeout.Infinite);
            }
        }
        finally
        {
            if (Interlocked.Decrement(ref _busy) == 0) _idle.Set();
        }
    }

    bool PollNow()
    {
        SendSubjectCalls();
        List<string> ack;
        Dictionary<string, Dictionary<string, string>> setErrs;
        string url;
        lock (_mu)
        {
            var delivery = AsObject(Stream.TryGetValue("delivery", out var raw) ? raw : null);
            url = delivery == null ? "" : Text(delivery, "endpoint_url");
            ack = _ack;
            _ack = new List<string>();
            setErrs = _errs;
            _errs = new Dictionary<string, Dictionary<string, string>>();
        }
        var body = new Dictionary<string, object?>
        {
            ["maxEvents"] = _maxEvents,
            ["returnImmediately"] = true,
        };
        if (ack.Count > 0) body["ack"] = ack;
        if (setErrs.Count > 0) body["setErrs"] = setErrs;
        int status;
        object? parsed;
        try
        {
            (status, parsed) = Call("POST", url, body, true);
        }
        catch (Exception)
        {
            Restore(ack, setErrs);
            throw;
        }
        if (status != 200)
        {
            Restore(ack, setErrs);
            var text = Clip(JsonMaps.Stringify(parsed));
            throw new SamlException("ssf", "the poll answered " + status + ": " + text);
        }
        var payload = AsObject(parsed) ?? new Dictionary<string, object?>();
        var sets = AsObject(payload.TryGetValue("sets", out var setsRaw) ? setsRaw : null) ?? new Dictionary<string, object?>();
        foreach (var pair in sets)
        {
            try
            {
                Handle(pair.Key, pair.Value as string ?? "");
            }
            catch (Exception ex)
            {
                _log.Warn("ssf: SET " + pair.Key + " refused: " + ex.Message);
                var kind = ex is SamlException saml && saml.Code == "signature" ? "invalid_key" : "invalid_request";
                lock (_mu) _errs[pair.Key] = new Dictionary<string, string> { ["err"] = kind, ["description"] = ex.Message };
                continue;
            }
            lock (_mu) _ack.Add(pair.Key);
        }
        return payload.TryGetValue("moreAvailable", out var more) && more is true;
    }

    void Restore(List<string> ack, Dictionary<string, Dictionary<string, string>> setErrs)
    {
        lock (_mu)
        {
            var mergedAck = new List<string>(ack);
            mergedAck.AddRange(_ack);
            _ack = mergedAck;
            var merged = new Dictionary<string, Dictionary<string, string>>(setErrs);
            foreach (var pair in _errs) merged[pair.Key] = pair.Value;
            _errs = merged;
        }
    }

    void Handle(string jti, string token)
    {
        var keys = Jwks(false);
        Dictionary<string, object?> header;
        Dictionary<string, object?> payload;
        try
        {
            (header, payload) = Jws.VerifyCompact(token, keys);
        }
        catch (SamlException ex) when (ex.Message.Contains("publishes no", StringComparison.Ordinal) || ex.Message.Contains("does not verify", StringComparison.Ordinal))
        {
            try
            {
                keys = Jwks(true);
            }
            catch
            {
                throw ex;
            }
            (header, payload) = Jws.VerifyCompact(token, keys);
        }
        if (header.TryGetValue("typ", out var typ) && typ != null && !string.Equals(typ as string, "secevent+jwt", StringComparison.OrdinalIgnoreCase))
            throw new SamlException("validation", "the SET's typ is " + (typ as string ?? ""));
        string issuer;
        object? want;
        lock (_mu)
        {
            issuer = Text(_config, "issuer");
            Stream.TryGetValue("aud", out want);
        }
        var gotIss = payload.TryGetValue("iss", out var issRaw) && issRaw is string issText ? issText : "";
        if (gotIss != issuer)
            throw new SamlException("validation", "the SET was issued by " + gotIss + ", not " + issuer);
        var wanted = Audience(want);
        var audience = Audience(payload.TryGetValue("aud", out var audRaw) ? audRaw : null);
        if (wanted.Count > 0 && !audience.Any(item => wanted.Contains(item)))
            throw new SamlException("validation", "the SET is for " + string.Join(", ", audience) + ", not this stream");
        if (payload.TryGetValue("jti", out var jtiRaw) && jtiRaw != null && (jtiRaw as string ?? "") != jti)
            throw new SamlException("validation", "the SET's jti is not the one it was delivered under");
        if (payload.TryGetValue("events", out var eventsRaw) && eventsRaw is Dictionary<string, object?> events && events.Count > 0)
        {
            foreach (var pair in events)
            {
                var body = pair.Value as Dictionary<string, object?> ?? new Dictionary<string, object?>();
                object? subjectSource = null;
                if (payload.TryGetValue("sub_id", out var subId) && subId != null) subjectSource = subId;
                else if (pair.Value is Dictionary<string, object?> typed && typed.TryGetValue("subject", out var subject)) subjectSource = subject;
                var subjectMap = Events.SubjectOf(subjectSource, issuer);
                var cutoff = Cutoff(payload);
                var sessions = SessionsFor(pair.Key, subjectMap, cutoff, out var newer);
                var ends = _endOn.Contains(pair.Key) && sessions.Count > 0;
                if (ends)
                {
                    BeforeEnding?.Invoke();
                    // The library's own removals first, so the sessions end
                    // whatever the application's callback does. Each is taken
                    // only if the index still tracks it from at or before the
                    // cut-off: a sign-in re-added under the same local id since
                    // it was selected is newer than the event, and stays.
                    newer += sessions.RemoveAll(localId => !Forget(localId, cutoff));
                    ends = sessions.Count > 0;
                }
                // One line per event, a count only, so a lagging clock or a wrong iat shows.
                if (newer > 0) _log.Info("ssf: kept " + newer + " session(s) signed in after the " + pair.Key + " event's cut-off");
                object? iat = null;
                if (payload.TryGetValue("iat", out var iatRaw) && iatRaw is long or double) iat = iatRaw;
                string? txn = payload.TryGetValue("txn", out var txnRaw) && txnRaw is string txnText ? txnText : null;
                var signal = new SignalEvent
                {
                    Type = pair.Key,
                    Payload = body,
                    Subject = subjectMap,
                    Jti = jti,
                    Sessions = sessions,
                    Ended = ends,
                    Iat = iat,
                    Txn = txn,
                };
                if (ends)
                {
                    // A callback that fails is logged, and the SET is still
                    // acknowledged.
                    try
                    {
                        var failure = _onEnd(sessions, signal);
                        if (failure != null)
                        {
                            _log.Error("ssf: onEndSessions threw for " + pair.Key + " (the sessions are ended and SET " + jti + " is still acknowledged): " + failure.Message);
                        }
                    }
                    catch (Exception ex)
                    {
                        _log.Error("ssf: onEndSessions threw for " + pair.Key + " (the sessions are ended and SET " + jti + " is still acknowledged): " + ex.Message);
                    }
                }
                List<Func<SignalEvent, Exception?>> handlers;
                lock (_mu)
                {
                    handlers = new List<Func<SignalEvent, Exception?>>();
                    if (_handlers.TryGetValue(pair.Key, out var typedHandlers)) handlers.AddRange(typedHandlers);
                    if (_handlers.TryGetValue("*", out var star)) handlers.AddRange(star);
                }
                foreach (var handler in handlers)
                {
                    try
                    {
                        var failure = handler(signal);
                        if (failure != null)
                            _log.Error("ssf: a handler for " + pair.Key + " threw (SET " + jti + " is still acknowledged): " + failure.Message);
                    }
                    catch (Exception ex)
                    {
                        _log.Error("ssf: a handler for " + pair.Key + " threw (SET " + jti + " is still acknowledged): " + ex.Message);
                    }
                }
            }
            return;
        }
        throw new SamlException("validation", "the SET carries no events");
    }

    // The latest tracked time (Unix ms) a session an event ends may have:
    // min(iat, arrival) + 60 s, so a SET delivered late does not end a sign-in
    // made after the event. A missing, non-numeric or out-of-range iat counts
    // as the arrival.
    internal static long Cutoff(Dictionary<string, object?> payload)
    {
        var arrival = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var at = arrival;
        double seconds = double.NaN;
        if (payload.TryGetValue("iat", out var raw))
        {
            if (raw is long whole) seconds = whole;
            else if (raw is double fraction) seconds = fraction;
        }
        if (double.IsFinite(seconds) && seconds > 0 && seconds < 253_402_300_799) at = Math.Min(arrival, (long)(seconds * 1000));
        return at + 60_000;
    }

    // The sessions an event names that the index tracked at or before the
    // cut-off; how many it left out for being newer is the caller's to log.
    List<string> SessionsFor(string eventType, Dictionary<string, string> subject, long cutoffMs, out int excluded)
    {
        var found = SessionsFor(eventType, subject);
        excluded = found.RemoveAll(localId => _index.TrackedAt(localId) is { } tracked && tracked > cutoffMs);
        return found;
    }

    List<string> SessionsFor(string eventType, Dictionary<string, string> subject)
    {
        if (eventType == Events.Event["verification"] || eventType == Events.Event["stream_updated"]) return new List<string>();
        // Only a session-revoked narrows to the session the subject names; an
        // account-wide event ends every session of the person, even when its
        // subject also names one session.
        var idpSession = subject.TryGetValue("idp_session", out var named) ? named : "";
        if (idpSession.Length > 0 && eventType == Events.Event["session_revoked"]) return _index.ByIdpSession(idpSession);
        if (subject.TryGetValue("person", out var person) && person.Length > 0) return _index.ByPerson(person);
        if (subject.TryGetValue("email", out var email) && email.Length > 0) return _index.ByEmail(email);
        // Naming only a provider session, an account-wide event ends every
        // session of the people who own it (its own sessions when no owner is
        // known).
        if (idpSession.Length > 0) return _index.ByOwnersOfIdpSession(idpSession);
        return new List<string>();
    }

    public void Verify(string state)
    {
        string endpoint;
        string streamId;
        lock (_mu)
        {
            endpoint = Text(_config, "verification_endpoint");
            streamId = Text(Stream, "stream_id");
        }
        if (endpoint.Length == 0) throw new SamlException("ssf", "the transmitter publishes no verification_endpoint");
        var body = new Dictionary<string, object?> { ["stream_id"] = streamId };
        if (state.Length > 0) body["state"] = state;
        var (status, _) = Call("POST", endpoint, body, true);
        if (status != 200 && status != 204)
            throw new SamlException("ssf", "verification answered " + status);
    }

    Dictionary<string, object?> Discover()
    {
        var url = _transmitter + "/.well-known/ssf-configuration";
        var (status, parsed) = Call("GET", url, null, false);
        var config = AsObject(parsed);
        if (status != 200 || config == null || Text(config, "configuration_endpoint").Length == 0 || Text(config, "jwks_uri").Length == 0)
            throw new SamlException("ssf", url + " answered " + status + " without a usable transmitter configuration");
        if (config.TryGetValue("delivery_methods_supported", out var supported) && supported is List<object?> methods && methods.Count > 0)
        {
            if (!methods.Any(item => item is string text && text == PollMethod))
                throw new SamlException("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
        }
        return config;
    }

    List<Dictionary<string, object?>> Jwks(bool force)
    {
        lock (_mu)
        {
            if (!force && _keys.Count > 0 && DateTimeOffset.UtcNow - _keysAt < TimeSpan.FromHours(1))
                return _keys;
        }
        string uri;
        lock (_mu) uri = Text(_config, "jwks_uri");
        var (status, parsed) = Call("GET", uri, null, false);
        var obj = AsObject(parsed);
        var raw = obj != null && obj.TryGetValue("keys", out var keysRaw) ? keysRaw as List<object?> : null;
        if (status != 200 || raw == null)
            throw new SamlException("ssf", "the transmitter's JWKS answered " + status);
        var keys = raw.OfType<Dictionary<string, object?>>().ToList();
        lock (_mu)
        {
            _keys = keys;
            _keysAt = DateTimeOffset.UtcNow;
        }
        return keys;
    }

    Dictionary<string, object?> EnsureStream()
    {
        var endpoint = "";
        lock (_mu) endpoint = Text(_config, "configuration_endpoint");
        var (status, parsed) = Call("GET", endpoint, null, false);
        if (status == 200)
        {
            var all = new List<object?>();
            if (parsed is List<object?> list) all = list;
            else if (parsed is Dictionary<string, object?>) all.Add(parsed);
            foreach (var item in all)
            {
                if (item is not Dictionary<string, object?> stream || Text(stream, "stream_id").Length == 0) continue;
                var delivery = AsObject(stream.TryGetValue("delivery", out var deliveryRaw) ? deliveryRaw : null);
                if (delivery != null && Text(delivery, "method") == PollMethod)
                    return WithRequestedEvents(stream, endpoint);
            }
        }
        else if (status != 404)
            throw new SamlException("ssf", "listing the streams at " + endpoint + " answered " + status + ": " + Clip(JsonMaps.Stringify(parsed)));
        var body = new Dictionary<string, object?>
        {
            ["delivery"] = new Dictionary<string, object?> { ["method"] = PollMethod },
            ["events_requested"] = _eventsRequested,
        };
        if (_description.Length > 0) body["description"] = _description;
        var (createdStatus, created) = Call("POST", endpoint, body, true);
        if ((createdStatus != 200 && createdStatus != 201) || created is not Dictionary<string, object?> made || Text(made, "stream_id").Length == 0)
            throw new SamlException("ssf", "creating a stream at " + endpoint + " answered " + createdStatus + ": " + Clip(JsonMaps.Stringify(created)));
        return made;
    }

    Dictionary<string, object?> WithRequestedEvents(Dictionary<string, object?> found, string endpoint)
    {
        var requested = StringList(found, "events_requested") ?? StringList(found, "events_delivered");
        if (requested == null) return found;
        var missing = _eventsRequested.Where(item => !requested.Contains(item)).ToList();
        if (missing.Count == 0) return found;
        var streamId = Text(found, "stream_id");
        var merged = new List<string>(requested);
        merged.AddRange(missing);
        var added = string.Join(", ", missing);
        try
        {
            var (status, parsed) = Call("PATCH", endpoint, new Dictionary<string, object?>
            {
                ["stream_id"] = streamId,
                ["events_requested"] = merged,
            }, true);
            if (status == 200 && parsed is Dictionary<string, object?> body && Text(body, "stream_id") == streamId)
            {
                if (!body.ContainsKey("delivery") && found.TryGetValue("delivery", out var delivery) && delivery != null)
                    body["delivery"] = delivery;
                return body;
            }
            _log.Error("ssf: adding " + added + " to stream " + streamId + " answered " + status + ": " + Clip(JsonMaps.Stringify(parsed)));
        }
        catch (Exception ex)
        {
            _log.Error("ssf: adding " + added + " to stream " + streamId + " failed: " + ex.Message);
        }
        return found;
    }

#if IYA_PEP
    void ArmPep()
    {
        if (_pep == null) return;
        var tlsKey = _tls == null ? "" : _tls.Key;
        if (tlsKey.Length > 0 && EmbeddedPep.SameThumbprint(tlsKey, _pep.KeyThumbprint()))
            throw new SamlException("config", "the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own");
        if (!EmbeddedPep.WantsEvents(_pep))
        {
            _pep = null;
            return;
        }
        var eventType = Pep.PoliciesChangedEvent;
        if (!_eventsRequested.Contains(eventType)) _eventsRequested.Add(eventType);
        var bound = _pep;
        On(eventType, signal =>
        {
            try
            {
                bound.OnPolicyEvent(JNode.Parse(JsonMaps.Stringify(signal.Payload)));
            }
            catch (Exception ex)
            {
                _log.Error("ssf: the PEP refused a policy event (the SET is still acknowledged): " + ex.Message);
            }
            return null;
        });
    }

    void ReportStreamAtStart()
    {
        if (_pep == null) return;
        Dictionary<string, object?> stream;
        lock (_mu) stream = Stream;
        var delivered = PolicyListed(stream, "events_delivered");
        var requested = PolicyListed(stream, "events_requested");
        var carried = delivered ?? requested ?? true;
        var state = carried ? "requested" : "excluded";
        _pepStream = state;
        SetPepStream(state);
    }

    void ReportPepStream(bool ok)
    {
        if (_pep == null) return;
        if (ok)
        {
            if (_pepStream != null) SetPepStream(_pepStream);
        }
        else SetPepStream("down");
    }

    void SetPepStream(string state)
    {
        try
        {
            EventStream value = state switch
            {
                "requested" => EventStream.Requested,
                "excluded" => EventStream.Excluded,
                "down" => EventStream.Down,
                _ => EventStream.None,
            };
            _pep?.SetEventStream(value);
        }
        catch (Exception ex)
        {
            _log.Warn("ssf: the PEP was not told the stream is " + state + ": " + ex.Message);
        }
    }

    internal void QueueApplicationSubject()
    {
        if (!_addSubjects || _pep == null) return;
        var application = _pep.Config().Application ?? "";
        if (application.Length == 0) return;
        lock (_subjectLock) _subjectCalls.Insert(0, (true, "opaque", application));
    }
#else
    // Without the embedded PEP (-p:IyaPep=true) there is no PEP to arm or to
    // tell about the stream, and the application is not a subject of it.
    void ArmPep()
    {
    }

    void ReportStreamAtStart()
    {
    }

    void ReportPepStream(bool ok)
    {
    }

    internal void QueueApplicationSubject()
    {
    }
#endif

    // Called between selecting the sessions an event ends and ending them;
    // a test re-adds a sign-in there.
    internal Action? BeforeEnding { get; set; }

    bool Forget(string localId, long cutoffMs)
    {
        lock (_trackGate)
        {
            if (!_index.TakeIfTrackedBy(localId, cutoffMs, out var record)) return false;
            if (record != null) SubjectsGone(record);
            return true;
        }
    }

    void Forget(string localId)
    {
        lock (_trackGate)
        {
            var record = _index.Take(localId);
            if (record != null) SubjectsGone(record);
        }
    }

    void SubjectsGone(SessionRecord record)
    {
        if (!_addSubjects) return;
        lock (_trackGate)
        {
            foreach (var (kind, value) in Identifiers(record))
            {
                var others = kind == "email" ? _index.HoldsEmail(value) : _index.HoldsPerson(value);
                if (!others) QueueSubject(false, kind, value);
            }
        }
    }

    void QueueSubject(bool add, string kind, string value)
    {
        lock (_subjectLock)
        {
            if (_subjectCalls.Count >= MaxSubjectCalls)
            {
                _subjectCalls.RemoveAt(0);
                _log.Warn("ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest");
            }
            _subjectCalls.Add((add, kind, value));
        }
    }

    void SendSubjectCalls()
    {
        string addEndpoint;
        string removeEndpoint;
        string issuer;
        string streamId;
        lock (_mu)
        {
            addEndpoint = Text(_config, "add_subject_endpoint");
            removeEndpoint = Text(_config, "remove_subject_endpoint");
            issuer = Text(_config, "issuer");
            streamId = Text(Stream, "stream_id");
        }
        if (streamId.Length == 0) return;
        List<(bool Add, string Kind, string Value)> calls;
        lock (_subjectLock)
        {
            calls = _subjectCalls.ToList();
            _subjectCalls.Clear();
        }
        foreach (var (add, kind, value) in calls)
        {
            var endpoint = add ? addEndpoint : removeEndpoint;
            var what = add ? "adding" : "removing";
            if (endpoint.Length == 0) continue;
            var subject = new Dictionary<string, object?> { ["format"] = kind };
            if (kind == "email") subject["email"] = value;
            else if (kind == "opaque") subject["id"] = value;
            else
            {
                subject["iss"] = issuer;
                subject["sub"] = value;
            }
            var body = new Dictionary<string, object?>
            {
                ["stream_id"] = streamId,
                ["subject"] = subject,
            };
            if (add) body["verified"] = true;
            var unexpected = true;
            string line;
            try
            {
                var (status, parsed) = Call("POST", endpoint, body, true);
                if (status == 200 || status == 204) continue;
                if (status == 403)
                {
                    unexpected = false;
                    line = "ssf: " + what + " an " + kind + " subject on stream " + streamId + " was refused (403; the transmitter may know no active session for it yet); not retried";
                }
                else line = "ssf: " + what + " an " + kind + " subject on stream " + streamId + " answered " + status + ": " + Clip(JsonMaps.Stringify(parsed));
            }
            catch (Exception ex)
            {
                line = "ssf: " + what + " an " + kind + " subject on stream " + streamId + " failed: " + ex.Message;
            }
            if (unexpected) _log.Error(line);
            else _log.Warn(line);
            _subjectError = line;
        }
    }

    static List<(string Kind, string Value)> Identifiers(SessionRecord record)
    {
        var found = new List<(string, string)>();
        if (record.Person.Length > 0) found.Add(("iss_sub", record.Person));
        if (record.Email.Length > 0) found.Add(("email", record.Email));
        return found;
    }

#if IYA_PEP
    static bool? PolicyListed(Dictionary<string, object?> stream, string key)
    {
        if (!stream.TryGetValue(key, out var value) || value is not List<object?> list) return null;
        var wanted = Pep.PoliciesChangedEvent;
        foreach (var item in list)
            if (item is string text && text == wanted) return true;
        return false;
    }
#endif

    static List<string>? StringList(Dictionary<string, object?> obj, string key)
    {
        if (!obj.TryGetValue(key, out var value) || value is not List<object?> list) return null;
        var found = new List<string>();
        foreach (var item in list)
            if (item is string text) found.Add(text);
            else found.Add(Convert.ToString(item, System.Globalization.CultureInfo.InvariantCulture) ?? "");
        return found;
    }

    (int Status, object? Parsed) Call(string method, string url, object? body, bool hasBody)
    {
        var headers = new Dictionary<string, string> { ["accept"] = "application/json" };
        if (_headers != null)
            foreach (var pair in _headers()) headers[pair.Key] = pair.Value;
        var payload = "";
        if (hasBody)
        {
            headers["content-type"] = "application/json";
            payload = JsonMaps.Stringify(body);
        }
        var answer = HttpSend.Send(url, method, headers, payload, _tls, "ssf");
        object? parsed = null;
        if (answer.Body.Length > 0)
        {
            try { parsed = JsonMaps.Parse(answer.Body); }
            catch (Exception) { parsed = answer.Body; }
        }
        return (answer.Status, parsed);
    }

    static List<string> Audience(object? value)
    {
        var found = new List<string>();
        switch (value)
        {
            case List<object?> list:
                foreach (var item in list)
                    if (item is string text) found.Add(text);
                break;
            case string text when text.Length > 0:
                found.Add(text);
                break;
            case null:
                break;
            default:
                found.Add(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? "");
                break;
        }
        return found;
    }

    static Dictionary<string, object?>? AsObject(object? value) => value as Dictionary<string, object?>;

    static List<object?>? AsList(object? value) => value as List<object?>;

    static string Text(Dictionary<string, object?> obj, string key) =>
        obj.TryGetValue(key, out var value) && value is string text ? text : "";

    static string Clip(string text) => text.Length > 300 ? text[..300] : text;

    sealed class PrintLogger : ISignalLogger
    {
        public static readonly PrintLogger Instance = new();
        public void Info(string message) => Console.WriteLine(message);
        public void Warn(string message) => Console.WriteLine(message);
        public void Error(string message) => Console.WriteLine(message);
    }
}
