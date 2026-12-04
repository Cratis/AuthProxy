// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Configuration;

namespace Cratis.AuthProxy.ApplicationContract.for_ApplicationContractTranslator;

/// <summary>
/// Specifies that the two forms of the shared contract fixture are one contract.
/// </summary>
/// <remarks>
/// The environment-variable fixture is a hand-maintained mirror of the JSON one, so a key added to either form
/// alone is a silent contract difference between a deployment configured through a file and the same deployment
/// configured through environment variables. The key sets are compared here so that a one-sided addition — for
/// example <c language="text">onboarding.expectedAccountCheck</c> — fails rather than drifts.
/// </remarks>
public class when_translating_the_environment_variable_fixture : given.contract_fixture
{
    IReadOnlyDictionary<string, string?> _fromJson;
    IReadOnlyDictionary<string, string?> _fromEnvironment;
    IEnumerable<string> _jsonContractKeys;
    IEnumerable<string> _environmentContractKeys;

    void Because()
    {
        var json = FromJson();
        var environment = FromEnvironmentFile();
        _fromJson = ApplicationContractTranslator.Translate(json);
        _fromEnvironment = ApplicationContractTranslator.Translate(environment);
        _jsonContractKeys = ContractKeysOf(json);
        _environmentContractKeys = ContractKeysOf(environment);
    }

    [Fact] void should_produce_the_same_number_of_settings() => _fromEnvironment.Count.ShouldEqual(_fromJson.Count);
    [Fact] void should_produce_the_same_settings() => _fromJson.All(_ => _fromEnvironment[_.Key] == _.Value).ShouldBeTrue();
    [Fact] void should_carry_the_same_contract_keys() => _environmentContractKeys.ShouldEqual(_jsonContractKeys);

    [Fact]
    void should_leave_the_expected_account_check_to_the_deployment_that_asks_for_it() =>
        _jsonContractKeys.Contains(ApplicationContractKeys.OnboardingValue("expectedAccountCheck")).ShouldBeFalse();

    [Fact]
    void should_switch_on_no_expected_account_check_from_either_form() =>
        _fromJson.Keys.Concat(_fromEnvironment.Keys).Any(_ => _.Contains("SignIn:ExpectedAccount", StringComparison.Ordinal)).ShouldBeFalse();

    static IEnumerable<string> ContractKeysOf(IConfiguration source) =>
        source.GetSection(ApplicationContractKeys.EnvironmentKey).GetChildren().Select(_ => _.Key).Order(StringComparer.Ordinal).ToArray();
}
