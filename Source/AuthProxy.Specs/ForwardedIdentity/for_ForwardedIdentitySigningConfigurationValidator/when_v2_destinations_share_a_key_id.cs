// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentitySigningConfigurationValidator;

/// <summary>
/// Specifies which configured destinations can share a v2 key identifier with independent keys.
/// </summary>
[PerFactSpecificationLifecycle]
public class when_v2_destinations_share_a_key_id : Specification
{
    C.AuthProxy _configuration;
    C.ForwardedIdentitySigning _second;

    static C.ForwardedIdentitySigning SigningSettings()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new()
        {
            Version = "v2",
            Audience = "app-a",
            KeyId = "active-key",
            PrivateKeyPkcs8Base64 = Convert.ToBase64String(key.ExportPkcs8PrivateKey())
        };
    }

    void Establish()
    {
        _second = SigningSettings();
        _configuration = new()
        {
            Services = new Dictionary<string, C.Service>
            {
                ["main"] = new() { Backend = new() { BaseUrl = "https://backend.test/app" }, ForwardedIdentity = SigningSettings() }
            }
        };
    }

    [Theory]
    [InlineData("https://other.test/app", "app-b", false)]
    [InlineData("https://other.test/app", "app-a", false)]
    [InlineData("https://backend.test/app", "app-b", false)]
    [InlineData("https://backend.test/app", "app-a", true)]
    public void should_allow_a_shared_service_key_id_only_for_a_backend_alias(string backend, string audience, bool allowed)
    {
        _second.Audience = audience;
        _configuration.Services["other"] = new() { Backend = new() { BaseUrl = backend }, ForwardedIdentity = _second };

        var result = new ForwardedIdentitySigningConfigurationValidator().Validate(null, _configuration);

        result.Succeeded.ShouldEqual(allowed);
        if (!allowed)
        {
            result.Failures.Single().ShouldEqual($"{C.AuthProxy.SectionKey}:Services:main:ForwardedIdentity; {C.AuthProxy.SectionKey}:Services:other:ForwardedIdentity");
        }
    }

    [Theory]
    [InlineData("https://other.test/app/tenants", "app-a", false)]
    [InlineData("https://backend.test/application/tenants", "app-a", false)]
    [InlineData("https://backend.test/app/tenants", "app-b", false)]
    [InlineData("https://backend.test/app/tenants", "app-a", true)]
    public void should_allow_a_shared_tenant_selection_key_id_only_for_its_own_backend_and_audience(string endpoint, string audience, bool allowed)
    {
        _second.Audience = audience;
        _configuration.TenantResolutions =
        [
            new()
            {
                Strategy = C.TenantSourceIdentifierResolverType.Selection,
                Options = new SelectionOptions { TenantsEndpoint = endpoint, ForwardedIdentity = _second }
            }
        ];

        var result = new ForwardedIdentitySigningConfigurationValidator().Validate(null, _configuration);

        result.Succeeded.ShouldEqual(allowed);
        if (!allowed)
        {
            result.Failures.Single().ShouldEqual($"{C.AuthProxy.SectionKey}:Services:main:ForwardedIdentity; {C.AuthProxy.SectionKey}:TenantResolutions:0:Options:ForwardedIdentity");
        }
    }
}
