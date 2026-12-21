// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Collections.Concurrent;

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>
/// Remembers, per AuthProxy instance, the grant answers that are still fresh.
/// </summary>
/// <param name="timeProvider">The source of the current time.</param>
/// <remarks>
/// The grant cache is what bounds the cost of re-checking: a live answer is trusted until the earliest of the
/// re-check interval, the grant's own <c language="text">validUntil</c> and the session's expiry, and asked about again after
/// that. Entries are keyed by the random session identifier and dropped when no longer fresh.
/// </remarks>
public sealed class OnBehalfSessionLedger(TimeProvider timeProvider)
{
    readonly ConcurrentDictionary<string, (OnBehalfGrant Grant, DateTimeOffset Until)> _grants = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the current time.
    /// </summary>
    public DateTimeOffset Now => timeProvider.GetUtcNow();

    /// <summary>
    /// Gets a grant answer that is still fresh.
    /// </summary>
    /// <param name="sessionId">The session identifier.</param>
    /// <param name="grant">The remembered grant.</param>
    /// <returns><see langword="true"/> when a fresh answer is remembered; otherwise <see langword="false"/>.</returns>
    public bool TryGetGrant(string sessionId, out OnBehalfGrant grant)
    {
        grant = OnBehalfGrant.Indeterminate;
        if (!_grants.TryGetValue(sessionId, out var entry))
        {
            return false;
        }

        if (entry.Until <= Now)
        {
            _grants.TryRemove(sessionId, out _);
            return false;
        }

        grant = entry.Grant;
        return true;
    }

    /// <summary>
    /// Remembers a live grant answer until it must be asked about again.
    /// </summary>
    /// <param name="sessionId">The session identifier.</param>
    /// <param name="grant">The live grant.</param>
    /// <param name="until">When the answer stops being fresh.</param>
    public void Remember(string sessionId, OnBehalfGrant grant, DateTimeOffset until)
    {
        Purge();
        _grants[sessionId] = (grant, until);
    }

    /// <summary>Drops a cached grant for an ended session.</summary>
    /// <param name="sessionId">The session identifier.</param>
    public void Forget(string sessionId) => _grants.TryRemove(sessionId, out _);

    void Purge()
    {
        var now = Now;
        foreach (var expired in _grants.Where(_ => _.Value.Until <= now).Select(_ => _.Key).ToArray())
        {
            _grants.TryRemove(expired, out _);
        }
    }
}
