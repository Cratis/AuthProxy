// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourcePoller.when_polling;

/// <summary>
/// The answer of the source reaches the lock, and the next poll waits the refresh interval.
/// </summary>
public class and_the_source_opens_the_lock : given.a_poller
{
    void Establish() => _live.ETag = "\"v7\"";

    async Task Because() => _next = await _poller.Poll(CancellationToken.None);

    [Fact] void should_open_the_lock() => _lock.IsOpen.ShouldBeTrue();
    [Fact] void should_answer_from_the_live_source() => _lock.Source.ShouldEqual(RehearsalSelectionLockSource.Live);
    [Fact] void should_wait_the_refresh_interval() => _next.ShouldEqual(TimeSpan.FromSeconds(45));
}
