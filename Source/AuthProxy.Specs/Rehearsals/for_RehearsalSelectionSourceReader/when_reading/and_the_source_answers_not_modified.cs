// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourceReader.when_reading;

/// <summary>
/// The entity tag held is sent as If-None-Match, and a 304 means the value held is current.
/// </summary>
public class and_the_source_answers_not_modified : given.a_live_source
{
    void Establish() => _live.Status = HttpStatusCode.NotModified;

    async Task Because() => _poll = await _live.Read("\"v7\"");

    [Fact] void should_report_not_modified() => _poll.Status.ShouldEqual(RehearsalSelectionPollStatus.NotModified);
    [Fact] void should_send_the_entity_tag_held() => _live.Requests.Single().Headers.GetValues("If-None-Match").Single().ShouldEqual("\"v7\"");
}
