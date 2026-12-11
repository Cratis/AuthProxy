// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

public class and_the_application_confirms_it : given.rehearsal_endpoints
{
    void Establish()
    {
        Post(WellKnownPaths.SelectRehearsal, """{ "rehearsal": "staging" }""");
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.Narrow));
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_answer_the_request() => _handled.ShouldBeTrue();
    [Fact] void should_succeed() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status200OK);
    [Fact] void should_confirm_it_as_a_selection() => _confirmations.Received(1).Confirm(_context, "staging", RehearsalConfirmationPurpose.Select);
    [Fact] void should_store_the_rehearsal_for_the_account() => Rehearsals.given.rehearsal_cookies.ReadBackRehearsal(_cookies, _context).ShouldEqual(Staging);
    [Fact] void should_answer_with_the_confirmed_rehearsal() => Body().GetProperty("rehearsal").GetString().ShouldEqual(Staging);
    [Fact] void should_answer_with_the_override_permission() => Body().GetProperty("overridePermission").GetString().ShouldEqual("narrow");
    [Fact] void should_not_be_cached() => _context.Response.Headers.CacheControl.ToString().ShouldEqual("no-store");
}
