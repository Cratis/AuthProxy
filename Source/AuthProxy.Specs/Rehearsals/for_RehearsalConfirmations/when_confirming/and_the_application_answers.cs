// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations.when_confirming;

/// <summary>
/// An authoritative no — including an application that does not map the endpoint because it allows no switching — is a
/// refusal; anything else that is not an answer leaves the selection unconfirmed.
/// </summary>
public class and_the_application_answers
{
    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "{}", RehearsalConfirmationStatus.Refused)]
    [InlineData(HttpStatusCode.Forbidden, "{}", RehearsalConfirmationStatus.Refused)]
    [InlineData(HttpStatusCode.NotFound, "{}", RehearsalConfirmationStatus.Refused)]
    [InlineData(HttpStatusCode.InternalServerError, "{}", RehearsalConfirmationStatus.Unavailable)]
    [InlineData(HttpStatusCode.OK, "not json", RehearsalConfirmationStatus.Unavailable)]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": ["Staging"] }""", RehearsalConfirmationStatus.Confirmed)]
    public async Task should_interpret_the_answer(HttpStatusCode status, string body, RehearsalConfirmationStatus expected)
    {
        using var application = new given.ConfirmingApplication { Status = status, Answer = body };

        var result = await application.Confirm("Staging");

        result.Status.ShouldEqual(expected);
    }

    [Theory]
    [InlineData("narrow", OverridePermission.Narrow)]
    [InlineData("widen", OverridePermission.Widen)]
    [InlineData("none", OverridePermission.None)]
    [InlineData("WIDEN", OverridePermission.None)]
    [InlineData("everything", OverridePermission.None)]
    public async Task should_grant_only_a_permission_it_recognizes(string permission, OverridePermission expected)
    {
        using var application = new given.ConfirmingApplication { Answer = $$"""{ "rehearsals": [], "overridePermission": "{{permission}}" }""" };

        var result = await application.Confirm(null);

        result.Status.ShouldEqual(RehearsalConfirmationStatus.Confirmed);
        result.Permission.ShouldEqual(expected);
    }
}
