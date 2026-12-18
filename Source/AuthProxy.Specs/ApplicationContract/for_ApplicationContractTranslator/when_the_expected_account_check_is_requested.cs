// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;
using Microsoft.Extensions.Configuration;

namespace Cratis.AuthProxy.ApplicationContract.for_ApplicationContractTranslator;

/// <summary>
/// Specifies the one contract key that switches the expected-account check on where the incident was reported: a
/// deployment configured through <c language="text">Cratis:AuthProxy:Application</c> has no other way to reach the section.
/// </summary>
/// <remarks>
/// The key is supplied on top of the shared fixture in both of its forms rather than written into either file: the
/// JSON and environment-variable fixtures are one contract that must carry the same keys — which
/// <see cref="when_translating_the_environment_variable_fixture"/> holds them to — so a deployment reading a file and
/// the same deployment reading environment variables are specified here to translate the key identically.
/// </remarks>
public class when_the_expected_account_check_is_requested : given.contract_fixture
{
    const string Section = $"{C.AuthProxy.SectionKey}:SignIn:ExpectedAccount";

    C.AuthProxy _checking;
    C.AuthProxy _notChecking;
    IReadOnlyDictionary<string, string?> _fromJson;
    IReadOnlyDictionary<string, string?> _fromEnvironment;
    Exception _malformed;
    Exception _emptiedOverTrue;

    async Task Because()
    {
        var json = WithExpectedAccountCheck(FromJson(), "true");
        var environment = WithExpectedAccountCheck(FromEnvironmentFile(), "true");
        _fromJson = ApplicationContractTranslator.Translate(json);
        _fromEnvironment = ApplicationContractTranslator.Translate(environment);
        _checking = Bind(_fromJson, json);
        _notChecking = Bind(ApplicationContractTranslator.Translate(FromJson()), FromJson());
        _malformed = await Catch.Exception(() =>
        {
            var refused = WithExpectedAccountCheck(FromJson(), "yes, please");
            ApplicationContractTranslator.Translate(refused);
            return Task.CompletedTask;
        });

        _emptiedOverTrue = await Catch.Exception(() =>
        {
            // Layered like a deployment: true in a settings file, emptied by an environment variable on top.
            var emptied = new ConfigurationBuilder()
                .AddConfiguration(WithExpectedAccountCheck(FromJson(), "true"))
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    [$"{ApplicationContractKeys.EnvironmentKey}:{ApplicationContractKeys.OnboardingValue("expectedAccountCheck")}"] = string.Empty
                })
                .Build();
            ApplicationContractTranslator.Translate(emptied);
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

    [Fact] void should_write_the_trust_setting() => _fromJson[$"{Section}:TrustInvitationIssuer"].ShouldEqual(bool.TrueString);
    [Fact] void should_write_the_issuer_setting() => _fromJson[$"{Section}:Issuer"].ShouldEqual("urn:cratis:ante:placeholder:default");
    [Fact] void should_write_the_audience_setting() => _fromJson[$"{Section}:Audience"].ShouldEqual("urn:cratis:ante:placeholder:default:lobby");

    [Fact]
    void should_translate_the_key_the_same_from_the_environment_variable_form() =>
        _fromEnvironment.Where(_ => _.Key.StartsWith(Section, StringComparison.Ordinal)).OrderBy(_ => _.Key, StringComparer.Ordinal)
            .ShouldEqual(_fromJson.Where(_ => _.Key.StartsWith(Section, StringComparison.Ordinal)).OrderBy(_ => _.Key, StringComparer.Ordinal));

    [Fact] void should_leave_the_section_unset_when_the_key_is_omitted() => (_notChecking.SignIn?.ExpectedAccount).ShouldBeNull();
    [Fact] void should_still_translate_the_invitation_trust_when_the_key_is_omitted() => _notChecking.Invite!.Issuer.ShouldEqual(_checking.Invite!.Issuer);

    [Fact] void should_refuse_a_value_that_is_not_a_boolean() => _malformed.ShouldBeOfExactType<ApplicationContractException>();

    [Fact] void should_refuse_an_empty_value_that_hides_a_true_underneath() => _emptiedOverTrue.ShouldBeOfExactType<ApplicationContractException>();

    [Fact]
    void should_name_the_key_it_refused() =>
        _malformed.Message.ShouldContain(ApplicationContractKeys.OnboardingValue("expectedAccountCheck"));

    static IConfiguration WithExpectedAccountCheck(IConfiguration fixture, string value)
    {
        var values = fixture.AsEnumerable().ToDictionary(_ => _.Key, _ => _.Value, StringComparer.OrdinalIgnoreCase);
        values[$"{ApplicationContractKeys.EnvironmentKey}:{ApplicationContractKeys.OnboardingValue("expectedAccountCheck")}"] = value;
        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }
}
