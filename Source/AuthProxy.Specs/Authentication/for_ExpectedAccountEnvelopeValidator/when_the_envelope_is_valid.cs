// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication.for_ExpectedAccountEnvelopeValidator;

/// <summary>
/// Specifies what a hand-off's verified envelope yields: the provider and subject the sign-in is constrained to, and
/// the hint the provider may be steered with.
/// </summary>
public class when_the_envelope_is_valid : given.an_expected_account_issuer
{
    ExpectedAccount _verified;
    ExpectedAccount _withoutAHint;

    async Task Because()
    {
        _verified = await _validator.Validate(Mint(), CancellationToken.None);
        _withoutAHint = await _validator.Validate(Mint(new EnvelopeOverrides { Hint = null }), CancellationToken.None);
    }

    [Fact] void should_verify_the_envelope() => _verified.ShouldNotBeNull();
    [Fact] void should_name_the_expected_provider() => _verified.ProviderKey.ShouldEqual(ProviderKey);
    [Fact] void should_name_the_expected_subject() => _verified.Subject.ShouldEqual(Subject);
    [Fact] void should_disclose_the_hint() => _verified.Hint.ShouldEqual(Hint);

    [Fact] void should_verify_an_envelope_that_discloses_no_hint() => _withoutAHint.ShouldNotBeNull();
    [Fact] void should_disclose_no_hint_when_the_envelope_carried_none() => _withoutAHint.Hint.ShouldBeEmpty();

    [Fact]
    async Task should_accept_nothing_when_the_check_is_not_configured()
    {
        // The deployment configures nothing, so there is nothing to honour and no envelope is accepted at all.
        var envelope = Mint();
        _config.SignIn!.ExpectedAccount = null;

        (await _validator.Validate(envelope, CancellationToken.None)).ShouldBeNull();
    }
}
