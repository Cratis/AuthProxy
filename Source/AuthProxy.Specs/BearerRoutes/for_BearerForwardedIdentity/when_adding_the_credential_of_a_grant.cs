// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.for_BearerForwardedIdentity;

public class when_adding_the_credential_of_a_grant : Specification
{
    const string Credential = "0d3a6c0e-6f0e-4c8e-9a3b-6a7a3f0d2b11";
    const string Forged = "11111111-1111-1111-1111-111111111111";

    ClientPrincipal _principal;
    ClientPrincipal _withoutCredential;

    void Because()
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "person"), new Claim("scope", "capture:write")], "Bearer"));
        var config = new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["app"] = new() { Backend = new() { BaseUrl = "https://backend.example.test" }, BearerRoutes = [new() { PathPrefix = "/api", Issuers = [new() { Issuer = "https://issuer.example.test" }], Audiences = ["backend"] }] } } };
        var route = BearerRouteTable.All(config).Single();
        _withoutCredential = BearerForwardedIdentity.From(BearerTokenValidation.Success(user, "tenant"), route).Principal;
        var forgedByTheToken = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "person"), new Claim(BearerRouteClaims.CredentialId, Forged)], "Bearer"));
        _principal = BearerForwardedIdentity.From(BearerTokenValidation.Success(forgedByTheToken, "tenant"), route).WithCredentialId(Credential).Principal;
    }

    [Fact] void should_carry_the_credential_the_issuer_reported() => _principal.Claims.Where(_ => _.Type == BearerRouteClaims.CredentialId).Select(_ => _.Value).ShouldContainOnly(Credential);
    [Fact] void should_carry_none_unless_it_was_added() => _withoutCredential.Claims.Any(_ => _.Type == BearerRouteClaims.CredentialId).ShouldBeFalse();
}
