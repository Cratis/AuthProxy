// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerIssuerMetadata;

public class when_reading_issuer_documents : Specification
{
    const string IssuerName = "https://issuer.example.test/tenant";
    const string MetadataAddress = "https://discovery.example.test/metadata";
    const string KeyAddress = "https://discovery.example.test/keys";

    static readonly ResolvedBearerIssuer _issuer = new(IssuerName, MetadataAddress, ["at+jwt"], true);

    [Fact]
    public async Task should_read_both_approved_documents_in_order()
    {
        using var rsa = RSA.Create(2048);
        var key = rsa.ExportParameters(false);
        var jwks = JsonSerializer.Serialize(new
        {
            keys = new[] { new { kty = "RSA", use = "sig", kid = "current", n = Base64UrlEncoder.Encode(key.Modulus), e = Base64UrlEncoder.Encode(key.Exponent) } },
        });
        using var transport = new RecordingTransport(Document(IssuerName, "https://DISCOVERY.example.test:443/keys"), jwks);
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Collection(transport.Requests,
            address => Assert.Equal(new Uri(MetadataAddress), address),
            address => Assert.Equal(new Uri(KeyAddress), address));
        keys!.Single().KeyId.ShouldEqual("current");
    }

    [Theory]
    [InlineData("https://issuer.example.test/Tenant")]
    [InlineData("https://issuer.example.test/tenant/")]
    [InlineData(null)]
    public async Task should_require_the_configured_issuer_name(string? issuerName)
    {
        using var transport = new RecordingTransport(Document(issuerName, KeyAddress));
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Equal(new Uri(MetadataAddress), Assert.Single(transport.Requests));
    }

    [Theory]
    [InlineData("https://issuer.example.test/keys")]
    [InlineData("https://discovery.example.test:8443/keys")]
    [InlineData("http://discovery.example.test/keys")]
    [InlineData("/keys")]
    [InlineData(null)]
    public async Task should_require_an_absolute_key_address_on_the_metadata_origin(string? keyAddress)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Equal(new Uri(MetadataAddress), Assert.Single(transport.Requests));
    }

    [Theory]
    [InlineData("http://localhost/metadata", true)]
    [InlineData("http://discovery.example.test/metadata", false)]
    public async Task should_apply_the_transport_policy_before_reading_metadata(string address, bool requireHttps)
    {
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress));
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer with { MetadataAddress = address, RequireHttps = requireHttps }, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Empty(transport.Requests);
    }

    static string Document(string? issuerName, string? keyAddress) => JsonSerializer.Serialize(new { issuer = issuerName, jwks_uri = keyAddress });

    static BearerIssuerMetadata CreateMetadata(RecordingTransport transport)
    {
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(BearerRouteDefaults.MetadataHttpClientName).Returns(_ => new HttpClient(transport, disposeHandler: false));
        return new BearerIssuerMetadata(factory, NullLogger<BearerIssuerMetadata>.Instance);
    }

    sealed class RecordingTransport(string document, string jwks = "{}") : HttpMessageHandler
    {
        internal List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Add(uri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(uri.AbsolutePath == "/metadata" ? document : jwks),
            });
        }
    }
}
