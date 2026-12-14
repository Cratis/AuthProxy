// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Invites.for_InviteConfigurationValidator;

public class when_strict_email_binding_is_required_without_an_email_claim : given.an_invite_configuration
{
    ValidateOptionsResult _result;

    void Because() => _result = Validate(new C.AuthProxy
    {
        Invite = new C.Invite
        {
            ExchangeUrl = "https://lobby.example.com/_invite/exchange",
            RequireVerifiedEmail = true,
        }
    });

    [Fact]
    void should_fail() => _result.Failed.ShouldBeTrue();

    [Fact]
    void should_report_the_exact_failure() =>
        _result.Failures.ShouldContainOnly(
            [
                "Invite.RequireVerifiedEmail is enabled but Invite.EmailClaim is not configured. " +
                "The invited address is read from the invitation capability's email claim."
            ]);
}
