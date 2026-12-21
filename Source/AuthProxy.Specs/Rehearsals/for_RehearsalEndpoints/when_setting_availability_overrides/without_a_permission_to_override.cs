// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_setting_availability_overrides;

public class without_a_permission_to_override : given.rehearsal_endpoints
{
    void Establish()
    {
        Post(WellKnownPaths.AvailabilityOverrides, $$"""{ "overrides": "{{Overrides}}" }""");
        Answer(new(RehearsalConfirmationStatus.Confirmed, null, OverridePermission.None));
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
    [Fact] void should_preserve_the_earlier_error() => Body().GetProperty("error").GetString().ShouldEqual("not-allowed");
    [Fact] void should_say_it_is_not_allowed() => Body().GetProperty("refusal").GetString().ShouldEqual("not-allowed");
    [Fact] void should_not_store_the_overrides() => Rehearsals.given.rehearsal_cookies.Value(_context, Cookies.AvailabilityOverrides).ShouldBeNull();
}
