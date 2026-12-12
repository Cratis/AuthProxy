// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

/// <summary>
/// A body sent without a length is still read only up to the limit.
/// </summary>
public class and_the_body_is_too_large : given.rehearsal_endpoints
{
    void Establish()
    {
        Post(WellKnownPaths.SelectRehearsal, $$"""{ "rehearsal": "Staging", "padding": "{{new string('x', 8192)}}" }""");
        _context.Request.ContentLength = null;
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse_the_request() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status400BadRequest);
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
