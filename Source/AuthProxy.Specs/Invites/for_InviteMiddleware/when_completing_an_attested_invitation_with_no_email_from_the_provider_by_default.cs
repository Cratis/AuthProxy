// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites.for_InviteMiddleware.given;

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware;

/// <summary>
/// A provider that supplies no address at all (a private GitHub email, an Entra account without
/// <c language="text">email_verified</c>) can still complete an invitation by default: the account's
/// address is not evidence the invitation asks for.
/// </summary>
public class when_completing_an_attested_invitation_with_no_email_from_the_provider_by_default : an_attested_invite_completion
{
    protected override bool RequireVerifiedEmail => false;
    protected override bool IncludeVerifiedEmailClaims => false;

    async Task Because() => await _middleware.InvokeAsync(_context);

    [Fact] void should_issue_a_complete_attestation() => _attestationIssuer.Identity.ShouldNotBeNull();
    [Fact] void should_not_attest_any_email() => _attestationIssuer.Identity!.Email.ShouldBeNull();
    [Fact] void should_call_the_completion_endpoint() => _handler.Request.ShouldNotBeNull();
    [Fact] void should_not_serve_the_email_unavailable_page() => _errorPageProvider.DidNotReceive().WriteErrorPageAsync(_context, WellKnownPageNames.InvitationEmailUnavailable, Arg.Any<int>(), Arg.Any<IReadOnlyDictionary<string, string>>());
}
