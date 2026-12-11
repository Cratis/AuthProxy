// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations.when_confirming;

public class and_the_application_does_not_list_the_rehearsal : given.a_confirming_application
{
    void Establish() => _application.Answer = """{ "rehearsals": ["Sandbox"], "overridePermission": "widen" }""";

    async Task Because() => _result = await _application.Confirm(Staging);

    [Fact] void should_refuse() => _result.Status.ShouldEqual(RehearsalConfirmationStatus.Refused);
    [Fact] void should_grant_no_override_permission() => _result.Permission.ShouldEqual(OverridePermission.None);
}
