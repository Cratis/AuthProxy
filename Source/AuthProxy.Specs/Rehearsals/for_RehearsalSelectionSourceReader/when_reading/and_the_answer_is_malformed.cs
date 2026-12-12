// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourceReader.when_reading;

/// <summary>
/// Anything but a JSON object with a boolean <c language="text">enabled</c> and an integer <c language="text">version</c> is not a live value.
/// </summary>
public class and_the_answer_is_malformed
{
    [Theory]
    [InlineData("""{ "enabled": "true", "version": 1 }""", "application/json")]
    [InlineData("""{ "enabled": true }""", "application/json")]
    [InlineData("""{ "version": 1 }""", "application/json")]
    [InlineData("""{ "enabled": true, "version": 1.5 }""", "application/json")]
    [InlineData("""{ "enabled": true, "version": "1" }""", "application/json")]
    [InlineData("[true, 1]", "application/json")]
    [InlineData("enabled", "application/json")]
    [InlineData("""{ "enabled": true, "version": 1 }""", "text/html")]
    public async Task should_not_read_a_value(string body, string contentType)
    {
        var source = new Rehearsals.given.LiveSource { Body = body, ContentType = contentType };

        (await source.Read()).Status.ShouldEqual(RehearsalSelectionPollStatus.Malformed);
    }

    [Fact]
    public async Task should_not_read_a_body_longer_than_the_limit()
    {
        var padding = new string(' ', RehearsalSelectionSourceReader.MaximumBodyLength);
        var source = new Rehearsals.given.LiveSource { Body = $$"""{ "enabled": true, "version": 1{{padding}} }""" };

        (await source.Read()).Status.ShouldEqual(RehearsalSelectionPollStatus.Malformed);
    }
}
