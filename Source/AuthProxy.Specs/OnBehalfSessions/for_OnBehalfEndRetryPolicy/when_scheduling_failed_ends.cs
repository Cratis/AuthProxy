// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions.for_OnBehalfEndRetryPolicy;

public class when_scheduling_failed_ends : Specification
{
    [Theory]
    [InlineData(1, 5)]
    [InlineData(2, 10)]
    [InlineData(3, 20)]
    [InlineData(7, 300)]
    [InlineData(200, 300)]
    public void should_double_the_backoff_to_its_cap_with_jitter(int attempts, int seconds)
    {
        var now = DateTimeOffset.UnixEpoch;
        (OnBehalfEndRetryPolicy.NextAttemptAt(attempts, now, 0) - now).ShouldEqual(TimeSpan.FromSeconds(seconds * 0.8));
        (OnBehalfEndRetryPolicy.NextAttemptAt(attempts, now, 0.5) - now).ShouldEqual(TimeSpan.FromSeconds(seconds));
        (OnBehalfEndRetryPolicy.NextAttemptAt(attempts, now, 1) - now).ShouldEqual(TimeSpan.FromSeconds(seconds * 1.2));
    }

    [Theory]
    [InlineData(86399, false)]
    [InlineData(86400, true)]
    public void should_stop_retrying_after_a_day(int seconds, bool exhausted)
    {
        var endedAt = DateTimeOffset.UnixEpoch;
        OnBehalfEndRetryPolicy.IsExhausted(endedAt, endedAt.AddSeconds(seconds)).ShouldEqual(exhausted);
    }
}
