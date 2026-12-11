// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.when_setting_availability_overrides;

public class with_a_permission_to_override : given.rehearsal_endpoints
{
    void Establish()
    {
        Rehearsals.given.rehearsal_cookies.SeedRehearsal(_cookies, _context, Staging);
        Post(WellKnownPaths.AvailabilityOverrides, $$"""{ "overrides": "{{Overrides}}" }""");
        Answer(new(RehearsalConfirmationStatus.Confirmed, Staging, OverridePermission.Widen));
    }

    async Task Because() => _handled = await _endpoints.TryHandle(_context);

    [Fact] void should_succeed() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status200OK);
    [Fact] void should_confirm_the_permission_in_the_selected_rehearsal() => _confirmations.Received(1).Confirm(_context, Staging, RehearsalConfirmationPurpose.Select);
    [Fact] void should_store_the_overrides_for_the_account() => Rehearsals.given.rehearsal_cookies.ReadBackOverrides(_cookies, _context).ShouldEqual(Overrides);
    [Fact] void should_answer_with_the_permission() => Body().GetProperty("overridePermission").GetString().ShouldEqual("widen");
}
