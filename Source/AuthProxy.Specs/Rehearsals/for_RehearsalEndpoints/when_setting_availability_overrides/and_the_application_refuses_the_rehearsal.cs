// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_setting_availability_overrides;

public class and_the_application_refuses_the_rehearsal : given.rehearsal_endpoints
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Post(WellKnownPaths.AvailabilityOverrides, $$"""{ "overrides": "{{Overrides}}" }""");
        Answer(RehearsalConfirmation.RefusedBecause(RehearsalRefusals.Forbidden));
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_refuse() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
    [Fact] void should_preserve_the_earlier_error() => Body().GetProperty("error").GetString().ShouldEqual("not-allowed");
    [Fact] void should_pass_the_applications_refusal_through() => Body().GetProperty("refusal").GetString().ShouldEqual("forbidden");
    [Fact] void should_not_store_the_overrides() => Rehearsals.given.rehearsal_cookies.Value(_context, Cookies.AvailabilityOverrides).ShouldBeNull();
}
