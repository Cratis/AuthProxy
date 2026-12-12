// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

public class and_the_application_refuses_it : given.rehearsal_endpoints
{
    void Establish()
    {
        Post(WellKnownPaths.SelectRehearsal, """{ "rehearsal": "Staging" }""");
        Answer(RehearsalConfirmation.Refused);
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
    [Fact] void should_say_it_is_not_allowed() => Body().GetProperty("error").GetString().ShouldEqual("not-allowed");
    [Fact] void should_not_store_a_selection() => Rehearsals.given.rehearsal_cookies.Value(_context, Cookies.Rehearsal).ShouldBeNull();
}
