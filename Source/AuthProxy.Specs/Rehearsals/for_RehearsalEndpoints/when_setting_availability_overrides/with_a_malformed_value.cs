// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_setting_availability_overrides;

public class with_a_malformed_value : given.rehearsal_endpoints
{
    void Establish() => Post(WellKnownPaths.AvailabilityOverrides, """{ "overrides": "v2.0123456789abcdef.BQ" }""");

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse_the_request() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status400BadRequest);
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
