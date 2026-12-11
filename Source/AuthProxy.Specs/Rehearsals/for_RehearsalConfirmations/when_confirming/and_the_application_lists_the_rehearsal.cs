// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ForwardedIdentity;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations.when_confirming;

public class and_the_application_lists_the_rehearsal : given.a_confirming_application
{
    async Task Because() => _result = await _application.Confirm("staging");

    [Fact] void should_confirm() => _result.Status.ShouldEqual(RehearsalConfirmationStatus.Confirmed);
    [Fact] void should_use_the_applications_spelling() => _result.Rehearsal.ShouldEqual(Staging);
    [Fact] void should_carry_the_override_permission() => _result.Permission.ShouldEqual(OverridePermission.Narrow);
    [Fact] void should_ask_the_confirmation_endpoint_for_a_selection() => _application.Requests.Single().RequestUri!.ToString().ShouldEqual("https://app.internal/.cratis/rehearsals/selectable?purpose=select&rehearsal=staging");
    [Fact] void should_ask_in_the_requests_tenant() => _application.Requests.Single().Headers.GetValues(Headers.TenantId).Single().ShouldEqual("tenant-a");
    [Fact] void should_ask_with_the_signed_in_identity() => _application.Requests.Single().Headers.Contains(Headers.Principal).ShouldBeTrue();
    [Fact] void should_sign_the_identity_for_the_confirming_service() => _application.Signer.Received(1).Sign(Arg.Any<HttpRequestMessage>(), new ForwardedIdentitySigningTarget(ForwardedIdentityFlow.RehearsalSelection, "app"));
}
