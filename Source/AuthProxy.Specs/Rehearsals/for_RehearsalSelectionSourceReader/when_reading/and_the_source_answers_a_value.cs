// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourceReader.when_reading;

/// <summary>
/// The source is asked with the credential, and its value and entity tag are read.
/// </summary>
public class and_the_source_answers_a_value : given.a_live_source
{
    void Establish() => _live.ETag = "\"v7\"";

    async Task Because() => _poll = await _live.Read();

    [Fact] void should_read_a_value() => _poll.Status.ShouldEqual(RehearsalSelectionPollStatus.Value);
    [Fact] void should_read_whether_the_lock_is_open() => _poll.Enabled.ShouldBeTrue();
    [Fact] void should_read_the_version() => _poll.Version.ShouldEqual(7L);
    [Fact] void should_read_the_entity_tag() => _poll.ETag.ShouldEqual("\"v7\"");
    [Fact] void should_get_the_configured_url() => _live.Requests.Single().RequestUri.ShouldEqual(new Uri(_live.Source.Url));
    [Fact] void should_send_the_credential_as_a_bearer_token() => _live.Requests.Single().Headers.Authorization!.ToString().ShouldEqual($"Bearer {_live.Source.Credential}");
    [Fact] void should_not_send_an_entity_tag_it_does_not_hold() => _live.Requests.Single().Headers.Contains("If-None-Match").ShouldBeFalse();
}
