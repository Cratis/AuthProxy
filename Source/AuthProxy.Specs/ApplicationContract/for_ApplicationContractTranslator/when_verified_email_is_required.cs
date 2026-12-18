// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Configuration;

namespace Cratis.AuthProxy.ApplicationContract.for_ApplicationContractTranslator;

/// <summary>
/// Specifies the contract key that binds an invitation to its recipient: without it, a deployment configured through
/// <c language="text">Cratis:AuthProxy:Application</c> cannot send the verified email an Ante that requires recipient
/// email evidence needs.
/// </summary>
/// <remarks>
/// As with <see cref="when_the_expected_account_check_is_requested"/>, the key is supplied on top of the shared
/// fixture rather than written into it, so the fixture stays the default contract.
/// </remarks>
public class when_verified_email_is_required : given.contract_fixture
{
    const string Setting = $"{C.AuthProxy.SectionKey}:Invite:RequireVerifiedEmail";

    C.AuthProxy _requiring;
    C.AuthProxy _notRequiring;
    C.AuthProxy _omitted;
    IReadOnlyDictionary<string, string?> _fromJson;
    IReadOnlyDictionary<string, string?> _fromEnvironment;
    IReadOnlyDictionary<string, string?> _withoutKey;
    Exception _malformed;

    async Task Because()
    {
        var json = WithRequireVerifiedEmail(FromJson(), "true");
        _fromJson = ApplicationContractTranslator.Translate(json);
        _fromEnvironment = ApplicationContractTranslator.Translate(WithRequireVerifiedEmail(FromEnvironmentFile(), "true"));
        _requiring = Bind(_fromJson, json);

        var off = WithRequireVerifiedEmail(FromJson(), "false");
        _notRequiring = Bind(ApplicationContractTranslator.Translate(off), off);

        _withoutKey = ApplicationContractTranslator.Translate(FromJson());
        _omitted = Bind(_withoutKey, FromJson());

        _malformed = await Catch.Exception(() =>
        {
            ApplicationContractTranslator.Translate(WithRequireVerifiedEmail(FromJson(), "yes, please"));
            return Task.CompletedTask;
        });
    }

    [Fact] void should_require_a_verified_email() => _requiring.Invite!.RequireVerifiedEmail.ShouldBeTrue();
    [Fact] void should_keep_the_default_email_claim() => _requiring.Invite!.EmailClaim.ShouldEqual("email");
    [Fact] void should_write_the_setting() => _fromJson[Setting].ShouldEqual(bool.TrueString);
    [Fact] void should_translate_the_key_the_same_from_the_environment_variable_form() => _fromEnvironment[Setting].ShouldEqual(_fromJson[Setting]);
    [Fact] void should_not_require_a_verified_email_when_the_key_is_false() => _notRequiring.Invite!.RequireVerifiedEmail.ShouldBeFalse();
    [Fact] void should_leave_the_setting_unset_when_the_key_is_omitted() => _withoutKey.ContainsKey(Setting).ShouldBeFalse();
    [Fact] void should_not_require_a_verified_email_when_the_key_is_omitted() => _omitted.Invite!.RequireVerifiedEmail.ShouldBeFalse();
    [Fact] void should_refuse_a_value_that_is_not_a_boolean() => _malformed.ShouldBeOfExactType<ApplicationContractException>();
    [Fact] void should_name_the_key_it_refused() => _malformed.Message.ShouldContain(ApplicationContractKeys.OnboardingValue("requireVerifiedEmail"));

    static IConfiguration WithRequireVerifiedEmail(IConfiguration fixture, string value)
    {
        var values = fixture.AsEnumerable().ToDictionary(_ => _.Key, _ => _.Value, StringComparer.OrdinalIgnoreCase);
        values[$"{ApplicationContractKeys.EnvironmentKey}:{ApplicationContractKeys.OnboardingValue("requireVerifiedEmail")}"] = value;
        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }
}
