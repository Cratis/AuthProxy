// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.for_BearerRouteConfigurationValidator;

/// <summary>A route's organization selection must name a backend path, a plain header and a bounded cache.</summary>
public class when_validating_organizations : Specification
{
    static string? Validate(C.BearerRouteOrganizations? organizations)
    {
        var options = new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service>
            {
                ["api"] = new()
                {
                    Backend = new() { BaseUrl = "https://backend.example.test" },
                    IdentityVerification = C.IdentityVerificationMode.BestEffort,
                    BearerRoutes = [new()
                    {
                        PathPrefix = "/api",
                        Issuers = [new() { Issuer = "https://issuer.example.test" }],
                        Audiences = ["direct-api"],
                        ResourceMetadataUrl = "https://direct.example.test/.well-known/oauth-protected-resource/api",
                        Organizations = organizations,
                    }],
                },
            },
        };

        return new BearerRouteConfigurationValidator().Validate(null, options).FailureMessage;
    }

    [Fact] void should_accept_a_route_without_organizations() => Validate(null).ShouldBeNull();
    [Fact] void should_accept_a_backend_path() => Validate(new() { Endpoint = "/api/internal/organizations" }).ShouldBeNull();

    [Theory]
    [InlineData("")]
    [InlineData("organizations")]
    [InlineData("//elsewhere.example.test/organizations")]
    [InlineData("/x://elsewhere.example.test")]
    public void should_refuse_an_endpoint_that_is_not_a_backend_path(string endpoint) => Validate(new() { Endpoint = endpoint }).ShouldContain("Endpoint");

    [Theory]
    [InlineData("")]
    [InlineData("X Organization")]
    [InlineData("X-Organization\r\nX-Other")]
    public void should_refuse_a_header_that_is_not_a_plain_name(string header) => Validate(new() { Endpoint = "/orgs", Header = header }).ShouldContain("Header");

    [Theory]
    [InlineData(-1)]
    [InlineData(301)]
    public void should_refuse_an_unbounded_cache(int seconds) => Validate(new() { Endpoint = "/orgs", CacheSeconds = seconds }).ShouldContain("CacheSeconds");
}
