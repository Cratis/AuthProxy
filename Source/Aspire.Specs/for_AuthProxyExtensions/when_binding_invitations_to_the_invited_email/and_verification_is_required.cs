// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire.for_AuthProxyExtensions.when_binding_invitations_to_the_invited_email;

/// <summary>
/// Strict recipient binding is opt-in; the proxy reads exactly this key, so the key and value are the contract.
/// </summary>
public class and_verification_is_required : given.an_auth_proxy_resource
{
    Dictionary<string, string> _environment;

    void Establish() => _resource.WithInviteEmailBinding("invited_email", requireVerifiedEmail: true);

    async Task Because() => _environment = await EnvironmentVariables();

    [Fact] void should_name_the_claim() => _environment["Cratis__AuthProxy__Invite__EmailClaim"].ShouldEqual("invited_email");
    [Fact] void should_require_the_verified_email() => _environment["Cratis__AuthProxy__Invite__RequireVerifiedEmail"].ShouldEqual("true");
}
