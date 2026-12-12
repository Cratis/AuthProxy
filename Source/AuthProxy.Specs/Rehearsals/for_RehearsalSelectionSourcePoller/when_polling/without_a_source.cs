// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourcePoller.when_polling;

/// <summary>
/// Without a configured source nothing is polled, and the lock is re-checked at the default interval.
/// </summary>
public class without_a_source : given.a_poller
{
    void Establish() => _config.Rehearsals.Selection.Source = null;

    async Task Because() => _next = await _poller.Poll(CancellationToken.None);

    [Fact] void should_not_poll() => _live.Requests.ShouldBeEmpty();
    [Fact] void should_wait_the_default_interval() => _next.ShouldEqual(C.RehearsalSelectionSource.DefaultRefreshInterval);
}
