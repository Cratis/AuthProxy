// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints;

public class when_leaving_a_rehearsal : given.rehearsal_endpoints
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Post(WellKnownPaths.SelectRehearsal, """{ "rehearsal": null }""");
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_succeed() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status200OK);
    [Fact] void should_remove_the_selection() => Rehearsals.given.rehearsal_cookies.Deleted(_context, Cookies.Rehearsal).ShouldBeTrue();
    [Fact] void should_answer_production() => Body().GetProperty("rehearsal").ValueKind.ShouldEqual(JsonValueKind.Null);
    [Fact] void should_not_need_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
