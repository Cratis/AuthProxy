// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;
using Microsoft.Extensions.Configuration;

namespace Cratis.AuthProxy.ApplicationContract.for_ApplicationContractTranslator;

/// <summary>
/// Specifies the one contract key that switches the expected-account check on where the incident was reported: a
/// deployment configured through <c language="text">Cratis:AuthProxy:Application</c> has no other way to reach the section.
/// </summary>
public class when_the_expected_account_check_is_requested : given.contract_fixture
{
    C.AuthProxy _checking;
    C.AuthProxy _notChecking;
    Exception _malformed;

    async Task Because()
    {
        _checking = Translate("true");
        _notChecking = Translate(null);
        _malformed = await Catch.Exception(() =>
        {
            Translate("yes, please");
            return Task.CompletedTask;
        });
    }

    [Fact] void should_configure_the_check() => _checking.SignIn!.ExpectedAccount.ShouldNotBeNull();
    [Fact] void should_trust_the_invitation_issuer_already_configured() => _checking.SignIn!.ExpectedAccount!.TrustInvitationIssuer.ShouldBeTrue();
    [Fact] void should_name_the_onboarding_issuer() => _checking.SignIn!.ExpectedAccount!.Issuer.ShouldEqual(_checking.Invite!.Issuer);
    [Fact] void should_name_the_onboarding_audience() => _checking.SignIn!.ExpectedAccount!.Audience.ShouldEqual(_checking.Invite!.Audience);
    [Fact] void should_configure_no_second_trust_source() => _checking.SignIn!.ExpectedAccount!.PublicKeyPem.ShouldBeEmpty();

    [Fact]
    void should_produce_a_valid_configuration() =>
        new ExpectedAccountConfigurationValidator().Validate(null, _checking).Succeeded.ShouldBeTrue();

    [Fact] void should_leave_the_section_unset_when_the_key_is_omitted() => _notChecking.SignIn?.ExpectedAccount.ShouldBeNull();
    [Fact] void should_still_translate_the_invitation_trust_when_the_key_is_omitted() => _notChecking.Invite!.Issuer.ShouldEqual(_checking.Invite!.Issuer);

    [Fact] void should_refuse_a_value_that_is_not_a_boolean() => _malformed.ShouldBeOfExactType<ApplicationContractException>();

    [Fact]
    void should_name_the_key_it_refused() =>
        _malformed.Message.ShouldContain(ApplicationContractKeys.OnboardingValue("expectedAccountCheck"));

    C.AuthProxy Translate(string? expectedAccountCheck)
    {
        var source = WithExpectedAccountCheck(expectedAccountCheck);
        return Bind(ApplicationContractTranslator.Translate(source), source);
    }

    IConfiguration WithExpectedAccountCheck(string? value)
    {
        var fixture = FromJson().AsEnumerable().ToDictionary(_ => _.Key, _ => _.Value, StringComparer.OrdinalIgnoreCase);
        if (value is not null)
        {
            fixture[$"{ApplicationContractKeys.EnvironmentKey}:{ApplicationContractKeys.OnboardingValue("expectedAccountCheck")}"] = value;
        }

        return new ConfigurationBuilder().AddInMemoryCollection(fixture).Build();
    }
}
