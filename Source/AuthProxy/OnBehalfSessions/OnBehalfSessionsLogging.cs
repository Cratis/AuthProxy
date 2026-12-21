// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

internal static partial class OnBehalfSessionsLogging
{
    [LoggerMessage(LogLevel.Warning, "On-behalf session refused: the actor does not satisfy the actor requirements (unsatisfied claim '{Claim}')")]
    internal static partial void ActorNotPermitted(this ILogger logger, string claim);

    [LoggerMessage(LogLevel.Warning, "On-behalf session refused: the application did not acknowledge the start")]
    internal static partial void SessionStartNotAcknowledged(this ILogger logger);

    [LoggerMessage(LogLevel.Information, "On-behalf session {SessionId} started")]
    internal static partial void SessionStarted(this ILogger logger, string sessionId);

    [LoggerMessage(LogLevel.Information, "On-behalf session {SessionId} ended: {Reason}")]
    internal static partial void SessionEnded(this ILogger logger, string sessionId, string reason);

    [LoggerMessage(LogLevel.Error, "On-behalf assertion could not be signed; the request was refused")]
    internal static partial void AssertionCouldNotBeSigned(this ILogger logger);

    [LoggerMessage(LogLevel.Debug, "On-behalf session {SessionId} end notification retry was scheduled")]
    internal static partial void SessionEndRetryScheduled(this ILogger logger, string sessionId);

    [LoggerMessage(LogLevel.Error, "On-behalf session {SessionId} end notification was abandoned after 24 hours without acknowledgement")]
    internal static partial void SessionEndNotificationAbandoned(this ILogger logger, string sessionId);

    [LoggerMessage(LogLevel.Error, "On-behalf session {SessionId} ended but its notification was not acknowledged and cannot be retried because the Redis queue was full")]
    internal static partial void SessionEndNotificationQueueFull(this ILogger logger, string sessionId);

    [LoggerMessage(LogLevel.Debug, "The on-behalf session end store could not be reached during session resolution")]
    internal static partial void SessionEndStoreCouldNotBeReached(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "The on-behalf session end store could not be reached during session termination")]
    internal static partial void SessionEndStoreCouldNotBeReachedDuringEnd(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "A pending on-behalf session end record {Member} could not be opened and was kept for a later retry")]
    internal static partial void SessionEndRecordCouldNotBeOpened(this ILogger logger, string member);

    [LoggerMessage(LogLevel.Error, "A pending on-behalf session end record {Member} was malformed and was discarded; the session stays ended but its end notification will not be retried")]
    internal static partial void SessionEndRecordDiscardedAsUnreadable(this ILogger logger, string member);

    [LoggerMessage(LogLevel.Debug, "The on-behalf end notification retry tick failed")]
    internal static partial void SessionEndRetryTickFailed(this ILogger logger);

    [LoggerMessage(LogLevel.Warning, "On-behalf sessions use local storage: an ended session is refused and its end notification retried only on this replica, and both are lost on restart. Set OnBehalf:SessionStore to Redis when running more than one replica.")]
    internal static partial void LocalSessionStoreSelected(this ILogger logger);

    [LoggerMessage(LogLevel.Information, "Redis storage was selected for on-behalf session ends with key prefix {KeyPrefix}")]
    internal static partial void RedisSessionStoreSelected(this ILogger logger, string keyPrefix);

    [LoggerMessage(LogLevel.Warning, "The on-behalf Redis connection uses plaintext because OnBehalf:Redis:AllowInsecureConnection is true. A future major release will require TLS. Configure ssl=true and set OnBehalf:Redis:AllowInsecureConnection to false to require TLS now.")]
    internal static partial void RedisSessionStoreUsesPlaintext(this ILogger logger);
}
