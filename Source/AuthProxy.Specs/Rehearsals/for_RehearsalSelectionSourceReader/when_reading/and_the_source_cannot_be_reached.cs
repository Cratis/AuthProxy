// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourceReader.when_reading;

/// <summary>
/// A source that cannot be reached is a failure, never an exception for the poller.
/// </summary>
public class and_the_source_cannot_be_reached : given.a_live_source
{
    void Establish() => _live.Failure = new HttpRequestException("connection refused");

    async Task Because() => _poll = await _live.Read();

    [Fact] void should_report_a_failure() => _poll.Status.ShouldEqual(RehearsalSelectionPollStatus.Failed);
}
