// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Records end markers and pending notifications in memory on this replica.</summary>
/// <param name="clock">The time source.</param>
/// <param name="config">The AuthProxy configuration, used for the notification timeout.</param>
/// <param name="lease">An explicit claim lease, overriding the one derived from configuration.</param>
internal sealed class LocalOnBehalfSessionEnds(TimeProvider clock, IOptionsMonitor<C.AuthProxy>? config = null, TimeSpan? lease = null) : IOnBehalfSessionEnds
{
    readonly Lock _gate = new();
    readonly Dictionary<string, Marker> _ended = new(StringComparer.Ordinal);
    readonly Dictionary<string, Scheduled> _pending = new(StringComparer.Ordinal);

    TimeSpan Lease => lease ?? ((config?.CurrentValue.OnBehalf?.Timeout ?? C.OnBehalf.DefaultTimeout) + OnBehalfEndRetryPolicy.LeaseMargin);

    /// <inheritdoc/>
    public Task<bool> TryRecordEnd(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct)
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            Purge(now);
            if (_ended.ContainsKey(session.SessionId) || _pending.ContainsKey(session.SessionId))
            {
                return Task.FromResult(false);
            }

            _ended.Add(session.SessionId, new(reason, OnBehalfEndRetryPolicy.MarkerUntil(session, endedAt)));
            _pending.Add(session.SessionId, new(new(session, reason, endedAt, 0), now.Add(Lease)));
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc/>
    public Task<OnBehalfEndLookup> Find(string sessionId, CancellationToken ct)
    {
        lock (_gate)
        {
            return Task.FromResult(_ended.TryGetValue(sessionId, out var marker) && marker.Until > clock.GetUtcNow()
                ? new OnBehalfEndLookup(OnBehalfEndLookupStatus.Ended, marker.Reason)
                : default);
        }
    }

    /// <inheritdoc/>
    public Task<bool> IsAvailable(CancellationToken ct) => Task.FromResult(true);

    /// <inheritdoc/>
    public Task Completed(string sessionId, bool acknowledged, CancellationToken ct)
    {
        lock (_gate)
        {
            if (acknowledged)
            {
                _pending.Remove(sessionId);
            }
            else if (_pending.TryGetValue(sessionId, out var scheduled))
            {
                var attempts = scheduled.End.Attempts + 1;
                var due = OnBehalfEndRetryPolicy.NextAttemptAt(attempts, clock.GetUtcNow(), Random.Shared.NextDouble());
                _pending[sessionId] = new(scheduled.End with { Attempts = attempts }, due);
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task Abandon(string sessionId, CancellationToken ct) => Completed(sessionId, true, ct);

    /// <inheritdoc/>
    public Task<IReadOnlyList<OnBehalfPendingEnd>> ClaimDue(int max, CancellationToken ct)
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            Purge(now);
            var claimed = _pending.Values.Where(item => item.Due <= now).OrderBy(item => item.Due).Take(max).ToArray();
            var leasedUntil = now.Add(Lease);
            foreach (var item in claimed)
            {
                _pending[item.End.Session.SessionId] = item with { Due = leasedUntil };
            }

            return Task.FromResult<IReadOnlyList<OnBehalfPendingEnd>>(claimed.Select(item => item.End).ToArray());
        }
    }

    /// <summary>Lists the ends recorded on this replica, with their pending notifications.</summary>
    /// <returns>The buffered ends.</returns>
    internal BufferedEnd[] Snapshot()
    {
        lock (_gate)
        {
            Purge(clock.GetUtcNow());
            return _ended.Select(pair => new BufferedEnd(pair.Key, pair.Value, _pending.GetValueOrDefault(pair.Key))).ToArray();
        }
    }

    /// <summary>Forgets an end after it was shared.</summary>
    /// <param name="sessionId">The ended session.</param>
    internal void RemoveBuffered(string sessionId)
    {
        lock (_gate)
        {
            _ended.Remove(sessionId);
            _pending.Remove(sessionId);
        }
    }

    void Purge(DateTimeOffset now)
    {
        foreach (var sessionId in _ended.Where(pair => pair.Value.Until <= now).Select(pair => pair.Key).ToArray())
        {
            _ended.Remove(sessionId);
        }

        foreach (var sessionId in _pending.Where(pair => pair.Value.End.EndedAt.Add(OnBehalfEndRetryPolicy.PendingRetention) <= now).Select(pair => pair.Key).ToArray())
        {
            _pending.Remove(sessionId);
        }
    }

    /// <summary>Why a session ended and until when it is refused.</summary>
    /// <param name="Reason">Why the session ended.</param>
    /// <param name="Until">When the marker expires.</param>
    internal sealed record Marker(OnBehalfSessionEndReason Reason, DateTimeOffset Until);

    /// <summary>A pending notification and when it is next due.</summary>
    /// <param name="End">The pending end.</param>
    /// <param name="Due">When the next attempt is due.</param>
    internal sealed record Scheduled(OnBehalfPendingEnd End, DateTimeOffset Due);

    /// <summary>An end recorded on this replica.</summary>
    /// <param name="SessionId">The ended session.</param>
    /// <param name="Marker">The ended marker.</param>
    /// <param name="Pending">The pending notification, if any.</param>
    internal sealed record BufferedEnd(string SessionId, Marker Marker, Scheduled? Pending);
}
