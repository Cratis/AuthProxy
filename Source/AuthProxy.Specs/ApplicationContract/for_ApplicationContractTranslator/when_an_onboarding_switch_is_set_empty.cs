// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Configuration;

namespace Cratis.AuthProxy.ApplicationContract.for_ApplicationContractTranslator;

/// <summary>
/// Specifies that the onboarding switches for security checks never read an empty value as no value, from any source:
/// an empty override would otherwise hide a <c language="text">true</c> configured underneath it and start AuthProxy
/// with the check off.
/// </summary>
public class when_an_onboarding_switch_is_set_empty : given.contract_fixture
{
    static readonly string[] _switches = ["requireVerifiedEmail", "expectedAccountCheck"];

    readonly Dictionary<string, Exception?> _emptiedOverTrue = [];
    readonly Dictionary<string, Exception?> _emptiedOverAFile = [];
    readonly Dictionary<string, Exception?> _emptyFile = [];
    readonly Dictionary<string, IReadOnlyDictionary<string, string?>> _fromAFile = [];

    async Task Because()
    {
        foreach (var name in _switches)
        {
            var key = $"{ApplicationContractKeys.EnvironmentKey}:{ApplicationContractKeys.OnboardingValue(name)}";
            var file = Path.Combine(_secrets, ApplicationContractKeys.OnboardingValue(name));

            _emptiedOverTrue[name] = await Translating(Layered(FromJson(), (key, "true"), (key, string.Empty)));

            await File.WriteAllTextAsync(file, "true\n");
            _fromAFile[name] = ApplicationContractTranslator.Translate(FromJson());
            _emptiedOverAFile[name] = await Translating(Layered(FromJson(), (key, string.Empty)));

            await File.WriteAllTextAsync(file, "\n");
            _emptyFile[name] = await Translating(FromJson());
            File.Delete(file);
        }
    }

    [Fact] void should_refuse_an_empty_value_over_a_true_underneath() => _switches.All(_ => _emptiedOverTrue[_] is ApplicationContractException).ShouldBeTrue();
    [Fact] void should_name_the_key_it_refused() => _switches.All(_ => _emptiedOverTrue[_]?.Message.Contains(ApplicationContractKeys.OnboardingValue(_), StringComparison.Ordinal) == true).ShouldBeTrue();
    [Fact] void should_refuse_an_empty_value_rather_than_fall_back_to_the_secrets_directory() => _switches.All(_ => _emptiedOverAFile[_] is ApplicationContractException).ShouldBeTrue();
    [Fact] void should_refuse_an_empty_file_in_the_secrets_directory() => _switches.All(_ => _emptyFile[_] is ApplicationContractException).ShouldBeTrue();
    [Fact] void should_read_the_requirement_from_the_secrets_directory_when_no_key_is_set() => _fromAFile["requireVerifiedEmail"][$"{C.AuthProxy.SectionKey}:Invite:RequireVerifiedEmail"].ShouldEqual(bool.TrueString);
    [Fact] void should_read_the_check_from_the_secrets_directory_when_no_key_is_set() => _fromAFile["expectedAccountCheck"][$"{C.AuthProxy.SectionKey}:SignIn:ExpectedAccount:TrustInvitationIssuer"].ShouldEqual(bool.TrueString);

    static Task<Exception?> Translating(IConfiguration configuration) =>
        Catch.Exception(() =>
        {
            ApplicationContractTranslator.Translate(configuration);
            return Task.CompletedTask;
        });

    static IConfiguration Layered(IConfiguration fixture, params (string Key, string Value)[] layers)
    {
        var builder = new ConfigurationBuilder().AddConfiguration(fixture);
        foreach (var (key, value) in layers)
        {
            builder.AddInMemoryCollection(new Dictionary<string, string?> { [key] = value });
        }

        return builder.Build();
    }
}
