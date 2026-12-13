// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations.when_confirming;

/// <summary>
/// A refusal carries the application's reason, so the caller can tell whom to ask. A reason that is not shaped like one,
/// or no reason at all, is <c language="text">forbidden</c>.
/// </summary>
public class and_the_application_refuses
{
    [Theory]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": ["Sandbox"], "overridePermission": "none", "refusal": "not-available" }""", "not-available")]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": [], "overridePermission": "none", "refusal": "forbidden" }""", "forbidden")]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": [], "overridePermission": "none", "refusal": "undeclared" }""", "undeclared")]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": [], "overridePermission": "none", "refusal": "a-later-reason" }""", "a-later-reason")]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": [], "overridePermission": "none", "refusal": "Not <b>available</b>" }""", "forbidden")]
    [InlineData(HttpStatusCode.OK, """{ "rehearsals": [], "overridePermission": "none" }""", "forbidden")]
    [InlineData(HttpStatusCode.Forbidden, """{ "refusal": "not-proven" }""", "not-proven")]
    [InlineData(HttpStatusCode.Forbidden, "not json", "forbidden")]
    [InlineData(HttpStatusCode.Unauthorized, "", "forbidden")]
    [InlineData(HttpStatusCode.NotFound, "", "switching-not-allowed")]
    public async Task should_carry_the_applications_reason(HttpStatusCode status, string body, string expected)
    {
        using var application = new given.ConfirmingApplication { Status = status, Answer = body };
        var result = await application.Confirm("Staging");
        result.Status.ShouldEqual(RehearsalConfirmationStatus.Refused);
        result.Refusal.ShouldEqual(expected);
    }
}
