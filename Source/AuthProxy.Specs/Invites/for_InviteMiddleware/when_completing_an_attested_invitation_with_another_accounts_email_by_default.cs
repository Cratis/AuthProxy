// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Invites.for_InviteMiddleware.given;

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware;

/// <summary>
/// An invitation names the address it was sent to, but by default the account that accepts it is a separate
/// matter: the capability is the recipient authority, so an account with a different, verified address still
/// completes it. The attestation then carries no email evidence, because none was required or checked.
/// </summary>
public class when_completing_an_attested_invitation_with_another_accounts_email_by_default : an_attested_invite_completion
{
    protected override bool RequireVerifiedEmail => false;

    async Task Because()
    {
        var identity = (ClaimsIdentity)_context.User.Identity!;
        identity.RemoveClaim(identity.FindFirst("email"));
        identity.AddClaim(new Claim("email", "someone-else@example.com"));

        await _middleware.InvokeAsync(_context);
    }

    [Fact] void should_issue_a_complete_attestation() => _attestationIssuer.Identity.ShouldNotBeNull();
    [Fact] void should_attest_the_provider_identity() => _attestationIssuer.Identity!.ProviderSubject.ShouldEqual("provider-subject");
    [Fact] void should_not_attest_any_email() => _attestationIssuer.Identity!.Email.ShouldBeNull();
    [Fact] void should_call_the_completion_endpoint() => _handler.Request.ShouldNotBeNull();
    [Fact] void should_not_serve_the_email_mismatch_page() => _errorPageProvider.DidNotReceive().WriteErrorPageAsync(_context, WellKnownPageNames.InvitationEmailMismatch, Arg.Any<int>(), Arg.Any<IReadOnlyDictionary<string, string>>());
}
