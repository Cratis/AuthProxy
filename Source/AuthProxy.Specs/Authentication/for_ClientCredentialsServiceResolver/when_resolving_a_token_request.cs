// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Authentication.for_ClientCredentialsServiceResolver;

public class when_resolving_a_token_request : Specification
{
    const string Generic = "The requested service is not available for client credentials.";
    const string Multiple = "Multiple services are configured for client credentials. Specify the 'service' form field.";

    static ClientCredentialsServiceResolver CreateResolver(params string[] clientCredentialServices)
    {
        var services = new Dictionary<string, C.Service>
        {
            ["plain"] = new() { Backend = new() { BaseUrl = "https://plain.example/" } },
            ["invalid"] = new() { Backend = new() { BaseUrl = "not a url" }, ClientCredentials = new() }
        };
        foreach (var name in clientCredentialServices)
        {
            services[name] = new() { Backend = new() { BaseUrl = $"https://{name}.example/" }, ClientCredentials = new() };
        }

        var options = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        options.CurrentValue.Returns(new C.AuthProxy { Services = services });
        return new(options, Substitute.For<ILogger<ClientCredentialsServiceResolver>>());
    }

    [Theory]
    [InlineData(null, false, "", Generic)]
    [InlineData("alpha", false, "", Generic)]
    public void should_refuse_generically_when_nothing_is_configured(string? requested, bool resolved, string expectedName, string expectedError)
    {
        var result = CreateResolver().TryResolveForTokenRequest(requested, out var service, out var error);
        result.ShouldEqual(resolved);
        error.ShouldEqual(expectedError);
        (service?.Name ?? string.Empty).ShouldEqual(expectedName);
    }

    [Theory]
    [InlineData("ALPHA", true, "alpha", "")]
    [InlineData("gamma", false, "", Generic)]
    [InlineData("plain", false, "", Generic)]
    [InlineData("invalid", false, "", Generic)]
    [InlineData(null, false, "", Multiple)]
    [InlineData("  ", false, "", Multiple)]
    public void should_resolve_by_name_with_several_services(string? requested, bool resolved, string expectedName, string expectedError)
    {
        var result = CreateResolver("alpha", "beta").TryResolveForTokenRequest(requested, out var service, out var error);
        result.ShouldEqual(resolved);
        error.ShouldEqual(expectedError);
        (service?.Name ?? string.Empty).ShouldEqual(expectedName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("alpha")]
    public void should_resolve_the_only_service_when_unnamed_or_named(string? requested)
    {
        var result = CreateResolver("alpha").TryResolveForTokenRequest(requested, out var service, out var error);
        result.ShouldBeTrue();
        service.Name.ShouldEqual("alpha");
        error.ShouldEqual(string.Empty);
    }
}
