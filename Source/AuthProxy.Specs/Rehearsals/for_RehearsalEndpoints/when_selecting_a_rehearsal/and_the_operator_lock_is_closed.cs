// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_selecting_a_rehearsal;

public class and_the_operator_lock_is_closed : given.rehearsal_endpoints
{
    void Establish()
    {
        _config.Rehearsals.Selection.Enabled = false;
        Post(WellKnownPaths.SelectRehearsal, """{ "rehearsal": "Staging" }""");
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
    [Fact] void should_preserve_the_earlier_error() => Body().GetProperty("error").GetString().ShouldEqual("disabled-by-operator");
    [Fact] void should_name_the_closed_lock() => Body().GetProperty("refusal").GetString().ShouldEqual("operator-lock-closed");
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
