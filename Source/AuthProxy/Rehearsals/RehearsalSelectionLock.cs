// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Telemetry;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// The operator lock: the configured default, <see cref="C.RehearsalSelection.Enabled"/>, overridden by a fresh value from
/// the live source, <see cref="C.RehearsalSelection.Source"/>.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><description>Without a source, or before it has answered, the configured default applies.</description></item>
/// <item><description>A live value wins while the source was reached within <see cref="C.RehearsalSelectionSource.MaxStaleness"/>;
/// a <c language="text">304</c> counts as reaching it.</description></item>
/// <item><description>Afterwards the configured default applies again (the fallback) until the source answers.</description></item>
/// <item><description>A value with a lower version than the last one seen is ignored, and does not refresh the live value.</description></item>
/// </list>
/// Every change of the answer is logged and counted. <see cref="RehearsalSelectionSourcePoller"/> feeds the polls and
/// re-evaluates the lock at each refresh, so a live value going stale is reported within one interval.
/// </remarks>
/// <param name="config">The auth proxy configuration.</param>
/// <param name="timeProvider">The clock.</param>
/// <param name="logger">The logger.</param>
public sealed class RehearsalSelectionLock(
    IOptionsMonitor<C.AuthProxy> config,
    TimeProvider timeProvider,
    ILogger<RehearsalSelectionLock> logger) : IRehearsalSelectionLock
{
    readonly Lock _reporting = new();
    LiveValue? _live;
    (bool Open, RehearsalSelectionLockSource Source)? _reported;

    /// <inheritdoc/>
    public bool IsOpen => Effective().Open;

    /// <inheritdoc/>
    public RehearsalSelectionLockSource Source => Effective().Source;

    /// <summary>
    /// Gets the entity tag of the live value held, to send as <c language="text">If-None-Match</c>.
    /// </summary>
    public string? ETag => Volatile.Read(ref _live)?.ETag;

    /// <summary>
    /// Takes the result of one poll of the live source and reports a change of the answer.
    /// </summary>
    /// <param name="poll">The poll.</param>
    /// <returns>What was done with it.</returns>
    public RehearsalSelectionPollOutcome Apply(RehearsalSelectionPoll poll)
    {
        var outcome = Take(poll);
        AuthProxyTelemetry.RehearsalSelectionSourcePolled(outcome);
        switch (outcome)
        {
            case RehearsalSelectionPollOutcome.OlderVersion:
                logger.OlderVersionIgnored(poll.Version, Volatile.Read(ref _live)?.Version ?? 0);
                break;
            case RehearsalSelectionPollOutcome.Malformed:
                logger.MalformedValueIgnored();
                break;
        }

        Evaluate();
        return outcome;
    }

    /// <summary>
    /// Forgets the live value, when the source it came from is no longer the configured one.
    /// </summary>
    public void Reset()
    {
        Volatile.Write(ref _live, null);
        Evaluate();
    }

    /// <summary>
    /// Reports a change of the answer since the last report: a log entry and a count.
    /// </summary>
    public void Evaluate()
    {
        var effective = Effective();
        lock (_reporting)
        {
            var previous = _reported;
            _reported = effective;
            if (previous is null)
            {
                logger.LockInitial(State(effective.Open), Name(effective.Source));
                return;
            }

            if (previous.Value.Source != effective.Source && effective.Source == RehearsalSelectionLockSource.Fallback)
            {
                logger.LiveValueStale();
            }

            if (previous.Value.Open != effective.Open)
            {
                logger.LockChanged(State(previous.Value.Open), State(effective.Open), Name(effective.Source));
                AuthProxyTelemetry.RehearsalSelectionLockChanged(effective.Open, effective.Source);
            }
        }
    }

    static string State(bool open) => open ? "open" : "closed";

    static string Name(RehearsalSelectionLockSource source) => source switch
    {
        RehearsalSelectionLockSource.Live => "live",
        RehearsalSelectionLockSource.Fallback => "fallback",
        _ => "configured",
    };

    RehearsalSelectionPollOutcome Take(RehearsalSelectionPoll poll)
    {
        var live = Volatile.Read(ref _live);
        var now = timeProvider.GetUtcNow();
        switch (poll.Status)
        {
            case RehearsalSelectionPollStatus.Value when live is not null && poll.Version < live.Version:
                return RehearsalSelectionPollOutcome.OlderVersion;

            case RehearsalSelectionPollStatus.Value:
                Volatile.Write(ref _live, new LiveValue(poll.Enabled, poll.Version, poll.ETag, now));
                return RehearsalSelectionPollOutcome.Updated;

            case RehearsalSelectionPollStatus.NotModified when live is not null:
                Volatile.Write(ref _live, live with { ReachedAt = now });
                return RehearsalSelectionPollOutcome.NotModified;

            case RehearsalSelectionPollStatus.Malformed:
                return RehearsalSelectionPollOutcome.Malformed;

            default:
                // A 304 for a value AuthProxy does not hold confirms nothing.
                return RehearsalSelectionPollOutcome.Failed;
        }
    }

    (bool Open, RehearsalSelectionLockSource Source) Effective()
    {
        var selection = config.CurrentValue.Rehearsals.Selection;
        var live = Volatile.Read(ref _live);
        if (selection.Source is null || live is null)
        {
            return (selection.Enabled, RehearsalSelectionLockSource.Configured);
        }

        return timeProvider.GetUtcNow() - live.ReachedAt <= selection.Source.MaxStaleness
            ? (live.Enabled, RehearsalSelectionLockSource.Live)
            : (selection.Enabled, RehearsalSelectionLockSource.Fallback);
    }

    sealed record LiveValue(bool Enabled, long Version, string? ETag, DateTimeOffset ReachedAt);
}
