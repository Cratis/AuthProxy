// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourceReader.when_reading;

/// <summary>
/// An error status is a failure to reach the source, never a value.
/// </summary>
public class and_the_source_answers_an_error : given.a_live_source
{
    void Establish() => _live.Status = HttpStatusCode.Unauthorized;

    async Task Because() => _poll = await _live.Read();

    [Fact] void should_report_a_failure() => _poll.Status.ShouldEqual(RehearsalSelectionPollStatus.Failed);
}
