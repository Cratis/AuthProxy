// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Records ended sessions and leases their pending notifications for delivery.</summary>
public interface IOnBehalfSessionEnds
{
    /// <summary>Records the first end and leases the notification for the inline send.</summary>
    /// <param name="session">The session that ended.</param>
    /// <param name="reason">Why it ended.</param>
    /// <param name="endedAt">When it ended.</param>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>Whether this call recorded the first end.</returns>
    Task<bool> TryRecordEnd(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct);

    /// <summary>Records the end, distinguishing an already-ended session from an unconfirmed write.</summary>
    /// <param name="session">The session to end.</param>
    /// <param name="reason">Why it ended.</param>
    /// <param name="endedAt">When it ended.</param>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>The recording outcome.</returns>
    async Task<OnBehalfEndRecordStatus> RecordEnd(OnBehalfSession session, OnBehalfSessionEndReason reason, DateTimeOffset endedAt, CancellationToken ct) =>
        await TryRecordEnd(session, reason, endedAt, ct) ? OnBehalfEndRecordStatus.Recorded : OnBehalfEndRecordStatus.AlreadyEnded;

    /// <summary>Looks up whether the session already ended.</summary>
    /// <param name="sessionId">The session identifier.</param>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>The lookup outcome.</returns>
    Task<OnBehalfEndLookup> Find(string sessionId, CancellationToken ct);

    /// <summary>Checks whether the store can answer.</summary>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>Whether the store is available.</returns>
    Task<bool> IsAvailable(CancellationToken ct);

    /// <summary>Removes an acknowledged notification, or reschedules a failed attempt.</summary>
    /// <param name="sessionId">The session identifier.</param>
    /// <param name="acknowledged">Whether the application acknowledged delivery.</param>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>The completion operation.</returns>
    Task Completed(string sessionId, bool acknowledged, CancellationToken ct);

    /// <summary>Removes a pending notification whose retry window passed.</summary>
    /// <param name="sessionId">The session identifier.</param>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>The abandonment operation.</returns>
    Task Abandon(string sessionId, CancellationToken ct);

    /// <summary>Leases pending notifications whose next delivery is due.</summary>
    /// <param name="max">The maximum number to lease.</param>
    /// <param name="ct">Cancels the operation.</param>
    /// <returns>The leased notifications.</returns>
    Task<IReadOnlyList<OnBehalfPendingEnd>> ClaimDue(int max, CancellationToken ct);
}
