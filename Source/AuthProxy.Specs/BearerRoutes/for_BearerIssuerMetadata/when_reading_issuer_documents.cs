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
    static readonly string _validKeys = KeySet(2048, "current");

    [Fact]
    public async Task should_read_both_approved_documents_in_order()
    {
        using var transport = new RecordingTransport(Document(IssuerName, "https://DISCOVERY.example.test:443/keys"));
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
    [InlineData("https://discovery.example.test.evil.example/keys")]
    [InlineData("https://evil-discovery.example.test/keys")]
    [InlineData("https://discovery.example.test./keys")]
    [InlineData("https://user@discovery.example.test/keys")]
    [InlineData("https://discovery.example.test/keys#fragment")]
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

    [Fact]
    public async Task should_refuse_metadata_with_a_repeated_issuer_property()
    {
        using var transport = new RecordingTransport($$"""{"issuer":"{{IssuerName}}","issuer":"https://other.example.test","jwks_uri":"{{KeyAddress}}"}""");
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Equal(new Uri(MetadataAddress), Assert.Single(transport.Requests));
    }

    [Theory]
    [InlineData("https://keys.example.test/keys", true)]
    [InlineData("https://KEYS.example.test:443/keys", true)]
    [InlineData("https://keys.example.test:8443/keys", false)]
    [InlineData("https://other.example.test/keys", false)]
    [InlineData("https://sub.keys.example.test/keys", false)]
    [InlineData("http://keys.example.test/keys", false)]
    public async Task should_read_keys_from_only_the_configured_extra_origin(string keyAddress, bool accepted)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);

        await metadata.GetSigningKeys(_issuer with { TrustedKeyOrigin = "https://keys.example.test:443" }, TestContext.Current.CancellationToken);

        Assert.Equal(accepted ? 2 : 1, transport.Requests.Count);
    }

    [Fact]
    public async Task should_not_share_cached_keys_between_issuers_with_different_key_origins()
    {
        using var transport = new RecordingTransport(Document(IssuerName, "https://keys.example.test/keys"));
        using var metadata = CreateMetadata(transport);

        var withOrigin = await metadata.GetSigningKeys(_issuer with { TrustedKeyOrigin = "https://keys.example.test:443" }, TestContext.Current.CancellationToken);
        var withoutOrigin = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.NotNull(withOrigin);
        Assert.Null(withoutOrigin);
        Assert.Equal(3, transport.Requests.Count);
    }

    [Theory]
    [InlineData("https://keys.example.test", "https://keys.example.test:443")]
    [InlineData("HTTPS://Keys.Example.Test:8443/", "https://keys.example.test:8443")]
    public void should_normalize_a_configured_key_origin(string configured, string expected)
    {
        var resolved = BearerRouteTable.TryResolveIssuer(Issuer(configured), out var issuer);

        Assert.True(resolved);
        Assert.Equal(expected, issuer.TrustedKeyOrigin);
    }

    [Theory]
    [InlineData("*.example.test")]
    [InlineData("https://*.example.test")]
    [InlineData("keys.example.test")]
    [InlineData("https://keys.example.test/path")]
    [InlineData("https://keys.example.test/?q=1")]
    [InlineData("https://user@keys.example.test")]
    [InlineData("https://keys.example.test#fragment")]
    [InlineData("http://keys.example.test")]
    [InlineData("http://localhost:5000")]
    public void should_refuse_an_issuer_with_an_unusable_key_origin(string configured) =>
        Assert.False(BearerRouteTable.TryResolveIssuer(Issuer(configured), out _));

    [Theory]
    [InlineData(KeyLeg.Metadata)]
    [InlineData(KeyLeg.Keys)]
    public async Task should_refuse_a_document_larger_than_the_bound(KeyLeg leg)
    {
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress)) { Oversize = leg };
        using var metadata = CreateMetadata(transport, _ => _.MaxResponseContentBufferSize = 1024);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Equal(leg == KeyLeg.Metadata ? 1 : 2, transport.Requests.Count);
    }

    [Theory]
    [InlineData(KeyLeg.Metadata)]
    [InlineData(KeyLeg.Keys)]
    public async Task should_give_up_on_a_document_that_does_not_arrive_in_time(KeyLeg leg)
    {
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress)) { Stall = leg };
        using var metadata = CreateMetadata(transport, _ => _.Timeout = TimeSpan.FromMilliseconds(100));

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Equal(leg == KeyLeg.Metadata ? 1 : 2, transport.Requests.Count);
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

    [Theory]
    [InlineData("https://discovery.example.test/metadata", true, null, "http://localhost/keys")]
    [InlineData("https://discovery.example.test/metadata", true, "http://keys.example.test", "http://keys.example.test/keys")]
    [InlineData("https://discovery.example.test/metadata", false, "http://keys.example.test", "http://keys.example.test/keys")]
    [InlineData("https://discovery.example.test/metadata", true, "http://localhost", "http://localhost/keys")]
    [InlineData("http://localhost/metadata", true, null, "http://localhost/keys")]
    public async Task should_refuse_a_key_address_the_transport_policy_does_not_permit(string metadataAddress, bool requireHttps, string? trustedKeyOrigin, string keyAddress)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);
        var issuer = _issuer with { MetadataAddress = metadataAddress, RequireHttps = requireHttps, TrustedKeyOrigin = trustedKeyOrigin };

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.True(transport.Requests.Count <= 1);
    }

    [Theory]
    [InlineData("http://localhost/metadata", null, "http://localhost/keys")]
    [InlineData("https://discovery.example.test/metadata", "http://localhost:80", "http://localhost/keys")]
    public async Task should_read_keys_over_plain_http_only_on_a_loopback_host_when_https_is_not_required(string metadataAddress, string? trustedKeyOrigin, string keyAddress)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);
        var issuer = _issuer with { MetadataAddress = metadataAddress, RequireHttps = false, TrustedKeyOrigin = trustedKeyOrigin };

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        Assert.NotNull(keys);
    }

    [Theory]
    [InlineData(1024, "RS256")]
    [InlineData(2048, "RS512")]
    public async Task should_refuse_a_key_set_without_a_usable_key(int bits, string algorithm)
    {
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress), KeySet(bits, "weak", algorithm));
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
    }

    [Fact]
    public async Task should_keep_only_usable_keys_of_a_mixed_key_set()
    {
        var mixed = $$"""{"keys":[{{KeyObject(1024, "weak")}},{{KeyObject(2048, "good")}}]}""";
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress), mixed);
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        keys!.Single().KeyId.ShouldEqual("good");
    }

    [Fact]
    public async Task should_log_a_warning_for_a_refused_key_address_and_for_an_unusable_key_set()
    {
        var logger = new CapturingLogger();
        using var refused = new RecordingTransport(Document(IssuerName, "https://other.example.test/keys"));
        using var refusedMetadata = CreateMetadata(refused, logger: logger);
        using var weak = new RecordingTransport(Document(IssuerName, KeyAddress), KeySet(1024, "weak"));
        using var weakMetadata = CreateMetadata(weak, logger: logger);

        await refusedMetadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);
        await weakMetadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);

        Assert.Equal(
            [("IssuerKeyAddressRefused", LogLevel.Warning), ("IssuerKeySetEmpty", LogLevel.Warning)],
            logger.Entries);
    }

    static string KeyObject(int bits, string keyId, string? algorithm = null)
    {
        using var rsa = RSA.Create(bits);
        var key = rsa.ExportParameters(false);
        return JsonSerializer.Serialize(new
        {
            kty = "RSA",
            use = "sig",
            kid = keyId,
            alg = algorithm,
            n = Base64UrlEncoder.Encode(key.Modulus),
            e = Base64UrlEncoder.Encode(key.Exponent),
        });
    }

    static string KeySet(int bits, string keyId, string? algorithm = null) => $$"""{"keys":[{{KeyObject(bits, keyId, algorithm)}}]}""";

    static string Document(string? issuerName, string? keyAddress) => JsonSerializer.Serialize(new { issuer = issuerName, jwks_uri = keyAddress });

    static Configuration.BearerIssuer Issuer(string trustedKeyOrigin) =>
        new() { Issuer = IssuerName, TrustedKeyOrigin = trustedKeyOrigin };

    static BearerIssuerMetadata CreateMetadata(RecordingTransport transport, Action<HttpClient>? configure = null, ILogger<BearerIssuerMetadata>? logger = null)
    {
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(BearerRouteDefaults.MetadataHttpClientName).Returns(_ =>
        {
            var client = new HttpClient(transport, disposeHandler: false);
            configure?.Invoke(client);
            return client;
        });
        return new BearerIssuerMetadata(factory, logger ?? NullLogger<BearerIssuerMetadata>.Instance);
    }

    public enum KeyLeg
    {
        None = 0,
        Metadata = 1,
        Keys = 2,
    }

    sealed class CapturingLogger : ILogger<BearerIssuerMetadata>
    {
        internal List<(string? Name, LogLevel Level)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((eventId.Name, logLevel));
    }

    sealed class RecordingTransport(string document, string? jwks = null) : HttpMessageHandler
    {
        internal List<Uri> Requests { get; } = [];
        internal KeyLeg Oversize { get; init; }
        internal KeyLeg Stall { get; init; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Add(uri);
            var leg = uri.AbsolutePath == "/metadata" ? KeyLeg.Metadata : KeyLeg.Keys;
            if (Stall == leg)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            var body = leg == KeyLeg.Metadata ? document : jwks ?? _validKeys;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(Oversize == leg ? new string(' ', 4096) + body : body),
            };
        }
    }
}
