// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace Cratis.AuthProxy.ForwardedIdentity.for_ForwardedIdentitySigningConfigurationValidator;

[PerFactSpecificationLifecycle]
public class when_role_authorities_share_signing_settings : given.a_signing_configuration
{
    C.RoleAuthority _authority;

    void Establish()
    {
        _authority = new() { Name = "identity", Url = "https://identity.test/access/main/me" };
        configuration.Services["main"].RoleAuthorities = [_authority];
    }

    [Theory]
    [InlineData("https://identity.test/access/other/me", false)]
    [InlineData("https://identity.test/access/main/me", true)]
    public void should_allow_shared_material_between_role_authorities_only_for_an_alias(string url, bool allowed)
    {
        configuration.Services["main"].ForwardedIdentity = null;
        _authority.ForwardedIdentity = settings;
        configuration.Services["other"] = new() { RoleAuthorities = [new() { Name = "identity", Url = url, ForwardedIdentity = settings }] };

        Validate();

        result.Succeeded.ShouldEqual(allowed);
    }

    [Fact]
    public void should_refuse_a_role_authority_reusing_a_service_v2_key_id()
    {
        configuration.Services["main"].ForwardedIdentity = V2Settings();
        _authority.ForwardedIdentity = V2Settings();

        Validate();

        result.Failed.ShouldBeTrue();
    }

    [Fact]
    public void should_refuse_a_role_authority_reusing_the_tenant_selection_key()
    {
        configuration.Services["main"].ForwardedIdentity = null;
        _authority.ForwardedIdentity = settings;
        configuration.TenantResolutions =
        [
            new()
            {
                Strategy = C.TenantSourceIdentifierResolverType.Selection,
                Options = new SelectionOptions { TenantsEndpoint = "https://identity.test/tenants", ForwardedIdentity = settings }
            }
        ];

        Validate();

        result.Failed.ShouldBeTrue();
    }

    static C.ForwardedIdentitySigning V2Settings()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new()
        {
            Version = "v2",
            Audience = "spec-backend",
            KeyId = "active-1",
            PrivateKeyPkcs8Base64 = Convert.ToBase64String(key.ExportPkcs8PrivateKey())
        };
    }
}
