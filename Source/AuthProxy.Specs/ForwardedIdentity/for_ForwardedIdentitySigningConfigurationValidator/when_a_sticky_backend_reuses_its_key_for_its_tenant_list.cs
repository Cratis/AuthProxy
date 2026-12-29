// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentitySigningConfigurationValidator;

[PerFactSpecificationLifecycle]
public class when_a_sticky_backend_reuses_its_key_for_its_tenant_list : given.a_signing_configuration
{
    [Theory]
    [InlineData("https://backend.test/app/tenants", true)]
    [InlineData("https://other.test/app/tenants", false)]
    [InlineData("https://backend.test/application/tenants", false)]
    public void should_share_only_with_a_tenant_list_under_its_base_url(string endpoint, bool allowed)
    {
        configuration.Services["main"].Backend = new() { BaseUrl = "https://backend.test/app", StickyRouting = new() { Enabled = true } };
        configuration.TenantResolutions =
        [
            new()
            {
                Strategy = C.TenantSourceIdentifierResolverType.Selection,
                Options = new SelectionOptions
                {
                    TenantsEndpoint = endpoint,
                    ForwardedIdentity = new() { Audience = settings.Audience, KeyId = "tenant-key-id", SecretBase64 = settings.SecretBase64 }
                }
            }
        ];
        Validate();
        result.Succeeded.ShouldEqual(allowed);
    }
}
