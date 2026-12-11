// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_discovering_switching;

public class and_the_operator_lock_is_open : given.rehearsal_endpoints
{
    void Establish()
    {
        _config.TenantResolutions =
        [
            new C.TenantResolution
            {
                Strategy = C.TenantSourceIdentifierResolverType.Selection,
                Options = new SelectionOptions { TenantsEndpoint = "https://platform.example.com/api/tenants/selectable" }
            }
        ];
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.None));
        Get(WellKnownPaths.Switching);
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_succeed() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status200OK);
    [Fact] void should_say_it_is_behind_the_proxy() => Body().GetProperty("proxy").GetBoolean().ShouldBeTrue();
    [Fact] void should_report_the_tenant_selectable() => Body().GetProperty("tenant").GetString().ShouldEqual("selectable");
    [Fact] void should_report_the_rehearsal_selectable() => Body().GetProperty("rehearsal").GetString().ShouldEqual("selectable");
    [Fact] void should_report_the_user_fixed() => Body().GetProperty("user").GetString().ShouldEqual("fixed");
    [Fact] void should_report_the_current_rehearsal() => Body().GetProperty("currentRehearsal").GetString().ShouldEqual(Staging);
}
