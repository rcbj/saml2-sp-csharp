// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.Saml;

/// <summary>
/// Where accepted assertion ids are remembered until they expire, so each is
/// accepted once. <see cref="MemoryReplayCache"/> is the default; an
/// application with several processes implements this over a shared store
/// (a database or cache with an atomic insert-if-absent).
/// </summary>
public interface IReplayCache
{
    /// <summary>
    /// Records <paramref name="assertionId"/> until <paramref name="expiresAt"/>
    /// and answers false, or answers true when it is already recorded and live.
    /// The check and the record must be ONE atomic step: of several callers
    /// presenting the same id at once, exactly one may get false.
    /// </summary>
    bool CheckAndRecord(string assertionId, DateTimeOffset expiresAt);
}

/// <summary>The in-process replay cache, bounded, safe from any thread.</summary>
public sealed class MemoryReplayCache : IReplayCache
{
    readonly object _gate = new();
    readonly Dictionary<string, long> _entries = new();
    readonly int _max;

    public MemoryReplayCache(int maxEntries = 0)
    {
        _max = maxEntries <= 0 ? 10000 : maxEntries;
    }

    public bool CheckAndRecord(string assertionId, DateTimeOffset expiresAt)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_gate)
        {
            if (_entries.TryGetValue(assertionId, out var until) && until > now) return true;
            if (_entries.Count >= _max)
            {
                foreach (var key in _entries.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToList())
                    _entries.Remove(key);
                if (_entries.Count >= _max)
                    throw new SamlException("replay", "the replay cache holds " + _max + " live assertions and cannot record another");
            }
            _entries[assertionId] = expiresAt.ToUnixTimeMilliseconds();
            return false;
        }
    }
}
