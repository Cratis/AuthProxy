// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Time limits and backoff for end notifications.</summary>
internal static class OnBehalfEndRetryPolicy
{
    /// <summary>The delay before the first retry, in milliseconds.</summary>
    internal const int FirstDelayMilliseconds = 5000;

    /// <summary>The longest delay between retries, in milliseconds.</summary>
    internal const int MaximumDelayMilliseconds = 300000;

    /// <summary>The highest power of two applied to the first delay.</summary>
    internal const int MaximumExponent = 6;

    /// <summary>The fraction by which a delay is randomly shortened or lengthened.</summary>
    internal const double Jitter = 0.2;

    /// <summary>The number of due ends claimed in one retry tick.</summary>
    internal const int BatchSize = 4;

    /// <summary>The maximum number of pending notifications kept in a Redis namespace.</summary>
    internal const int SharedPendingLimit = 16384;

    /// <summary>How often due ends are claimed.</summary>
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);

    /// <summary>The time added to the notification timeout to lease a claimed end.</summary>
    internal static readonly TimeSpan LeaseMargin = TimeSpan.FromSeconds(30);

    /// <summary>How long after the end a notification is retried.</summary>
    internal static readonly TimeSpan RetryWindow = TimeSpan.FromHours(24);

    /// <summary>How long a pending end record is kept.</summary>
    internal static readonly TimeSpan PendingRetention = TimeSpan.FromHours(25);
    static readonly TimeSpan _markerMargin = TimeSpan.FromHours(1);

    /// <summary>Calculates when the next attempt is due.</summary>
    /// <param name="attempts">The attempts made so far.</param>
    /// <param name="now">The current time.</param>
    /// <param name="jitter01">A random value between 0 and 1.</param>
    /// <returns>The time of the next attempt.</returns>
    internal static DateTimeOffset NextAttemptAt(int attempts, DateTimeOffset now, double jitter01)
    {
        var delay = Math.Min(FirstDelayMilliseconds * (1 << Math.Min(attempts - 1, MaximumExponent)), MaximumDelayMilliseconds);
        return now.AddMilliseconds(delay * (1 - Jitter + (2 * Jitter * jitter01)));
    }

    /// <summary>Tells whether the retry window for an end has passed.</summary>
    /// <param name="endedAt">When the session ended.</param>
    /// <param name="now">The current time.</param>
    /// <returns>True when no more attempts are made.</returns>
    internal static bool IsExhausted(DateTimeOffset endedAt, DateTimeOffset now) => now >= endedAt.Add(RetryWindow);

    /// <summary>Calculates how long the ended marker must refuse the session.</summary>
    /// <param name="session">The ended session.</param>
    /// <param name="endedAt">When the session ended.</param>
    /// <returns>The time until which the marker is kept.</returns>
    internal static DateTimeOffset MarkerUntil(OnBehalfSession session, DateTimeOffset endedAt)
    {
        var deadline = endedAt.Add(RetryWindow);
        return (session.ExpiresAt > deadline ? session.ExpiresAt : deadline).Add(_markerMargin);
    }
}
