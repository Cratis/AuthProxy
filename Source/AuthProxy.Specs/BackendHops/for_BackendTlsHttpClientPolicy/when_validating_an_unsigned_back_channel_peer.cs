// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net.Security;

namespace Cratis.AuthProxy.BackendHops.for_BackendTlsHttpClientPolicy;

[PerFactSpecificationLifecycle]
public class when_validating_an_unsigned_back_channel_peer : given.a_tls_policy
{
    void Establish()
    {
        configuration.Invite = new() { StageUrl = "https://stage.example/stage", ExchangeUrl = "http://insecure.example/exchange" };
        configuration.Link = new() { ExchangeUrl = "https://localhost:8443/exchange" };
    }

    [Theory]
    [InlineData("stage.example", true)]
    [InlineData("localhost", false)]
    public void should_keep_system_trust_only_when_the_host_is_not_already_covered(string host, bool accepted)
    {
        using var other = new given.TestCertificates();
        using var server = other.Issue(host: host);

        // Model platform trust without installing a root into the system trust store.
        policy.ValidateServerCertificate(host, server, null, SslPolicyErrors.None).ShouldEqual(accepted);
    }

    [Theory]
    [InlineData("stage.example", true, SslPolicyErrors.RemoteCertificateChainErrors, true)]
    [InlineData("stage.example", false, SslPolicyErrors.RemoteCertificateChainErrors, false)]
    [InlineData("insecure.example", true, SslPolicyErrors.RemoteCertificateChainErrors, false)]
    [InlineData("stage.example", true, SslPolicyErrors.RemoteCertificateNameMismatch, false)]
    [InlineData("stage.example", true, SslPolicyErrors.RemoteCertificateNotAvailable, false)]
    public void should_apply_private_trust_only_on_an_eligible_https_hop_with_a_matching_peer(
        string host, bool clientCertificateConfigured, SslPolicyErrors errors, bool accepted)
    {
        if (!clientCertificateConfigured) configuration.BackendTls.ClientCertificate = null;
        using var server = errors == SslPolicyErrors.RemoteCertificateNotAvailable ? null : certificates.Issue(host: host);

        policy.ValidateServerCertificate(host, server, null, errors).ShouldEqual(accepted);
    }

    [Fact]
    void should_reject_an_https_peer_untrusted_by_both_authorities()
    {
        using var other = new given.TestCertificates();
        using var server = other.Issue(host: "stage.example");

        policy.ValidateServerCertificate("stage.example", server, null, SslPolicyErrors.RemoteCertificateChainErrors).ShouldBeFalse();
    }

    [Fact]
    void should_not_offer_the_client_certificate_to_a_host_configured_only_for_http() =>
        policy.SelectClientCertificate("insecure.example").ShouldBeNull();
}
