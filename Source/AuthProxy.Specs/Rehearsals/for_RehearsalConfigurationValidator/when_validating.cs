// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfigurationValidator;

/// <summary>
/// A rehearsal configuration that could not be honored is refused at startup rather than discovered on a request.
/// </summary>
public class when_validating
{
    [Fact]
    public void should_accept_the_closed_lock_by_default() => Validate(new C.AuthProxy()).Succeeded.ShouldBeTrue();

    [Fact]
    public void should_accept_an_open_lock_confirmed_by_an_hmac_signing_service() => Validate(Open("v1")).Succeeded.ShouldBeTrue();

    [Fact]
    public void should_refuse_an_open_lock_confirmed_by_a_service_whose_proof_cannot_cover_the_rehearsal() =>
        Validate(Open("v2")).Failures!.Single().ShouldContain("ForwardedIdentity must be configured with the HMAC proof");

    [Fact]
    public void should_refuse_an_open_lock_without_a_confirming_service()
    {
        var config = Open("v1");
        config.Rehearsals.Selection.Service = "missing";

        Validate(config).Failures!.Single().ShouldContain("Rehearsals:Selection:Service");
    }

    [Fact]
    public void should_refuse_a_client_registration_naming_no_rehearsal()
    {
        var config = Open("v1");
        config.Rehearsals.Clients["importer"] = "Production";

        Validate(config).Failures!.Single().ShouldContain("Rehearsals:Clients:importer");
    }

    [Fact]
    public void should_refuse_a_client_registration_the_closed_lock_would_ignore()
    {
        var config = new C.AuthProxy();
        config.Rehearsals.Clients["importer"] = "Staging";

        Validate(config).Failures!.Single().ShouldContain("requires");
    }

    [Fact]
    public void should_accept_a_live_source() => Validate(WithSource(_ => { })).Succeeded.ShouldBeTrue();

    [Fact]
    public void should_accept_a_client_registration_a_live_source_may_open()
    {
        var config = WithSource(_ => { });
        config.Rehearsals.Selection.Enabled = false;
        config.Rehearsals.Clients["importer"] = "Staging";

        Validate(config).Succeeded.ShouldBeTrue();
    }

    [Fact]
    public void should_require_a_confirming_service_for_a_live_source_with_the_lock_closed()
    {
        var config = new C.AuthProxy();
        config.Rehearsals.Selection.Source = Rehearsals.given.selection_lock.Source;

        Validate(config).Failures!.Single().ShouldContain("Rehearsals:Selection:Service");
    }

    [Theory]
    [InlineData("http://direct.example.com/lock", C.DeploymentProfile.Default, "must use HTTPS")]
    [InlineData("direct.example.com/lock", C.DeploymentProfile.Default, "absolute HTTPS URL")]
    [InlineData("https://user:secret@direct.example.com/lock", C.DeploymentProfile.Default, "absolute HTTPS URL")]
    [InlineData("ftp://direct.example.com/lock", C.DeploymentProfile.Default, "absolute HTTPS URL")]
    public void should_refuse_a_source_url_that_is_not_https(string url, C.DeploymentProfile profile, string failure)
    {
        var config = WithSource(source => source.Url = url);
        config.Profile = profile;

        Validate(config).Failures!.Single().ShouldContain(failure);
    }

    [Fact]
    public void should_accept_an_http_source_in_local_development()
    {
        var config = WithSource(source => source.Url = "http://localhost:5000/lock");
        config.Profile = C.DeploymentProfile.LocalDevelopment;

        Validate(config).Succeeded.ShouldBeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("too-short-to-be-a-credential")]
    [InlineData("a credential with spaces in it that is long enough")]
    public void should_refuse_a_weak_or_malformed_credential(string credential) =>
        Validate(WithSource(source => source.Credential = credential)).Failures!.Single().ShouldContain("Source:Credential");

    [Theory]
    [InlineData("00:00:01", "00:10:00", "RefreshInterval")]
    [InlineData("02:00:00", "1.00:00:00", "RefreshInterval")]
    [InlineData("00:00:30", "00:00:30", "MaxStaleness")]
    [InlineData("00:00:30", "2.00:00:00", "MaxStaleness")]
    public void should_refuse_intervals_that_are_not_sane(string refresh, string staleness, string failure) =>
        Validate(WithSource(source =>
        {
            source.RefreshInterval = TimeSpan.Parse(refresh, System.Globalization.CultureInfo.InvariantCulture);
            source.MaxStaleness = TimeSpan.Parse(staleness, System.Globalization.CultureInfo.InvariantCulture);
        })).Failures!.Single().ShouldContain(failure);

    static C.AuthProxy WithSource(Action<C.RehearsalSelectionSource> configure)
    {
        var config = Open("v1");
        var source = Rehearsals.given.selection_lock.Source;
        configure(source);
        config.Rehearsals.Selection.Source = source;
        return config;
    }

    static ValidateOptionsResult Validate(C.AuthProxy config) => new RehearsalConfigurationValidator().Validate(null, config);

    static C.AuthProxy Open(string version) => new()
    {
        Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = true } },
        Services = new Dictionary<string, C.Service>
        {
            ["app"] = new()
            {
                Backend = new C.ServiceEndpoint { BaseUrl = "https://app.internal" },
                ForwardedIdentity = new C.ForwardedIdentitySigning { Version = version },
            }
        }
    };
}
