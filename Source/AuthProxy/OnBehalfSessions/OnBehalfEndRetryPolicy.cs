// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>Time limits and backoff for end notifications.</summary>
internal static class OnBehalfEndRetryPolicy
{
    internal const int FirstDelayMilliseconds = 5000;
    internal const int MaximumDelayMilliseconds = 300000;
    internal const int MaximumExponent = 6;
    internal const double Jitter = 0.2;
    internal const int BatchSize = 4;
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan LeaseMargin = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan RetryWindow = TimeSpan.FromHours(24);
    internal static readonly TimeSpan PendingRetention = TimeSpan.FromHours(25);
    static readonly TimeSpan _markerMargin = TimeSpan.FromHours(1);

    internal static DateTimeOffset NextAttemptAt(int attempts, DateTimeOffset now, double jitter01)
    {
        var delay = Math.Min(FirstDelayMilliseconds * (1 << Math.Min(attempts - 1, MaximumExponent)), MaximumDelayMilliseconds);
        return now.AddMilliseconds(delay * (1 - Jitter + (2 * Jitter * jitter01)));
    }

    internal static bool IsExhausted(DateTimeOffset endedAt, DateTimeOffset now) => now >= endedAt.Add(RetryWindow);

    internal static DateTimeOffset MarkerUntil(OnBehalfSession session, DateTimeOffset endedAt)
    {
        var deadline = endedAt.Add(RetryWindow);
        return (session.ExpiresAt > deadline ? session.ExpiresAt : deadline).Add(_markerMargin);
    }
}
