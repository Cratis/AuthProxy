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
