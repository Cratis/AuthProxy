// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BackendHops.for_BackendTlsHttpClientPolicy;

public class when_unsigned_identity_back_channels_are_configured : given.a_tls_policy
{
    void Establish()
    {
        configuration.Invite = new()
        {
            StageUrl = "https://stage.example/stage",
            ExchangeUrl = "https://invite.example/exchange",
            Lobby = new() { Registration = new() { BaseUrl = "https://registration.example/register" } }
        };
        configuration.Link = new() { ExchangeUrl = "https://link.example/exchange" };
        configuration.SignIn = new() { NotifyUrl = "https://notify.example/notify" };
    }

    [Theory]
    [InlineData("stage.example")]
    [InlineData("invite.example")]
    [InlineData("link.example")]
    [InlineData("NOTIFY.EXAMPLE")]
    public void should_offer_the_client_certificate_to_the_https_host(string host) =>
        policy.SelectClientCertificate(host).ShouldNotBeNull();

    [Theory]
    [InlineData("identity.example")]
    [InlineData("registration.example")]
    [InlineData("stage.example.other.example")]
    public void should_not_offer_the_client_certificate_to_other_hosts(string host) =>
        policy.SelectClientCertificate(host).ShouldBeNull();
}
