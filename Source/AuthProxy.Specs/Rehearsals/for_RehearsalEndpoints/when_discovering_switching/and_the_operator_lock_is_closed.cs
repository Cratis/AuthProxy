// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_discovering_switching;

public class and_the_operator_lock_is_closed : given.rehearsal_endpoints
{
    void Establish()
    {
        _config.Rehearsals.Selection.Enabled = false;
        Get(WellKnownPaths.Switching);
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_succeed() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status200OK);
    [Fact] void should_report_the_tenant_fixed_without_tenant_selection() => Body().GetProperty("tenant").GetString().ShouldEqual("fixed");
    [Fact] void should_report_which_lock_is_closed() => Body().GetProperty("rehearsal").GetString().ShouldEqual("disabled-by-operator");
    [Fact] void should_report_production() => Body().GetProperty("currentRehearsal").ValueKind.ShouldEqual(JsonValueKind.Null);
}
