// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerIssuerMetadata;

public class when_reading_issuer_documents : Specification
{
    const string IssuerName = "https://issuer.example.test/tenant";
    const string MetadataAddress = "https://discovery.example.test/metadata";
    const string KeyAddress = "https://discovery.example.test/keys";

    static readonly ResolvedBearerIssuer _issuer = new(IssuerName, MetadataAddress, ["at+jwt"], true);
    static readonly string _validKeys = KeySet(2048, "current");

    [Theory]
    [InlineData("keys")]
    [InlineData("Keys")]
    public async Task should_read_both_approved_documents_in_order(string keySetProperty)
    {
        using var transport = new RecordingTransport(
            Document(IssuerName, "https://DISCOVERY.example.test:443/keys"),
            $$"""{"{{keySetProperty}}":[{{KeyObject(2048, "current")}}]}""");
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
    [InlineData("https://discovery.example.test.evil.example/keys")]
    [InlineData("https://evil-discovery.example.test/keys")]
    [InlineData("https://discovery.example.test./keys")]
    public async Task should_refuse_an_untrusted_origin_when_the_restriction_is_on(string keyAddress)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);
        var config = new Configuration.BearerIssuer { Issuer = IssuerName, MetadataAddress = MetadataAddress, RestrictKeyOrigin = true };
        Assert.True(BearerRouteTable.TryResolveIssuer(config, out var issuer));

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.Equal(new Uri(MetadataAddress), Assert.Single(transport.Requests));
    }

    [Fact]
    public async Task should_allow_an_untrusted_origin_and_warn_by_default()
    {
        const string otherKeyAddress = "https://keys.example.test/keys";
        var logger = new CapturingLogger();
        using var transport = new RecordingTransport(Document(IssuerName, otherKeyAddress));
        using var metadata = CreateMetadata(transport, logger: logger);
        var config = new Configuration.BearerIssuer { Issuer = IssuerName, MetadataAddress = MetadataAddress };
        Assert.True(BearerRouteTable.TryResolveIssuer(config, out var issuer));

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        Assert.Equal("current", Assert.Single(keys!).KeyId);
        Assert.Equal([new Uri(MetadataAddress), new Uri(otherKeyAddress)], transport.Requests);
        Assert.Equal(("IssuerKeyOriginAllowedWithoutRestriction", LogLevel.Warning), Assert.Single(logger.Entries));
    }

    [Theory]
    [InlineData("http://discovery.example.test/keys")]
    [InlineData("https://user@discovery.example.test/keys")]
    [InlineData("https://discovery.example.test/keys#fragment")]
    [InlineData("/keys")]
    [InlineData(null)]
    public async Task should_require_a_usable_https_key_address_even_without_restricting_origin(string? keyAddress)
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

        await metadata.GetSigningKeys(_issuer with { RestrictKeyOrigin = true, TrustedKeyOrigin = "https://keys.example.test:443" }, TestContext.Current.CancellationToken);

        Assert.Equal(accepted ? 2 : 1, transport.Requests.Count);
    }

    [Fact]
    public async Task should_not_share_cached_keys_between_issuers_with_different_key_origins()
    {
        using var transport = new RecordingTransport(Document(IssuerName, "https://keys.example.test/keys"));
        using var metadata = CreateMetadata(transport);

        var withOrigin = await metadata.GetSigningKeys(_issuer with { RestrictKeyOrigin = true, TrustedKeyOrigin = "https://keys.example.test:443" }, TestContext.Current.CancellationToken);
        var withoutOrigin = await metadata.GetSigningKeys(_issuer with { RestrictKeyOrigin = true }, TestContext.Current.CancellationToken);

        Assert.NotNull(withOrigin);
        Assert.Null(withoutOrigin);
        Assert.Equal(3, transport.Requests.Count);
    }

    [Fact]
    public async Task should_not_reuse_keys_from_an_untrusted_origin_after_enabling_the_restriction()
    {
        using var transport = new RecordingTransport(Document(IssuerName, "https://keys.example.test/keys"));
        using var metadata = CreateMetadata(transport);

        var unrestricted = await metadata.GetSigningKeys(_issuer, TestContext.Current.CancellationToken);
        var restricted = await metadata.GetSigningKeys(_issuer with { RestrictKeyOrigin = true }, TestContext.Current.CancellationToken);

        Assert.NotNull(unrestricted);
        Assert.Null(restricted);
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
    [InlineData("https://discovery.example.test/metadata", true, "http://localhost", "http://localhost/keys")]
    [InlineData("http://localhost/metadata", true, null, "http://localhost/keys")]
    public async Task should_refuse_a_key_address_the_transport_policy_does_not_permit(string metadataAddress, bool requireHttps, string? trustedKeyOrigin, string keyAddress)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);
        var issuer = _issuer with { MetadataAddress = metadataAddress, RequireHttps = requireHttps, TrustedKeyOrigin = trustedKeyOrigin };

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        Assert.Null(keys);
        Assert.DoesNotContain(transport.Requests, address => address.AbsolutePath == "/keys");
    }

    [Theory]
    [InlineData("http://localhost/metadata", null, "http://localhost/keys")]
    [InlineData("https://discovery.example.test/metadata", "http://localhost:80", "http://localhost/keys")]
    public async Task should_read_keys_over_plain_http_on_a_loopback_host_when_https_is_not_required(string metadataAddress, string? trustedKeyOrigin, string keyAddress)
    {
        using var transport = new RecordingTransport(Document(IssuerName, keyAddress));
        using var metadata = CreateMetadata(transport);
        var issuer = _issuer with { MetadataAddress = metadataAddress, RequireHttps = false, TrustedKeyOrigin = trustedKeyOrigin };

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        Assert.NotNull(keys);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task should_apply_the_configured_origin_policy_to_http_keys_of_a_development_issuer(bool restrictKeyOrigin)
    {
        const string developmentIssuer = "http://localhost:8081/issuer";
        const string discovery = "http://localhost:8081/metadata";
        const string keyAddress = "http://keycloak:8080/keys";
        var config = new Configuration.BearerIssuer { Issuer = developmentIssuer, MetadataAddress = discovery, RestrictKeyOrigin = restrictKeyOrigin };
        Assert.True(BearerRouteTable.TryResolveIssuer(config, out var issuer));
        var logger = new CapturingLogger();
        using var transport = new RecordingTransport(Document(developmentIssuer, keyAddress));
        using var metadata = CreateMetadata(transport, logger: logger);

        var keys = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);

        if (restrictKeyOrigin)
        {
            Assert.Null(keys);
            Assert.Equal(new Uri(discovery), Assert.Single(transport.Requests));
        }
        else
        {
            Assert.Equal("current", Assert.Single(keys!).KeyId);
            Assert.Equal([new Uri(discovery), new Uri(keyAddress)], transport.Requests);
            Assert.Equal(("NonLoopbackHttpSigningKeysAllowed", LogLevel.Warning), Assert.Single(logger.Entries));
        }
    }

    [Theory]
    [InlineData("short RSA")]
    [InlineData("different alg")]
    [InlineData("other EC curve")]
    [InlineData("unparsable x5c")]
    [InlineData("mismatched x5c")]
    [InlineData("certificate only")]
    public async Task should_keep_compatible_signing_keys_and_warn_until_strong_keys_are_required(string compatibilityCase)
    {
        const string keyId = "legacy";
        using var rsa = RSA.Create(compatibilityCase == "short RSA" ? 1024 : 2048);
        using var other = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var keyObject = compatibilityCase switch
        {
            "different alg" => RsaObject(rsa, keyId, certificate: null, algorithm: "RS512"),
            "other EC curve" => EcObject(ec, "P-384", keyId),
            "unparsable x5c" => RsaObject(rsa, keyId, "not-a-certificate"),
            "mismatched x5c" => RsaObject(rsa, keyId, Certificate(other)),
            "certificate only" => JsonSerializer.Serialize(new { kty = "RSA", kid = keyId, x5c = new[] { Certificate(rsa) } }),
            _ => RsaObject(rsa, keyId, certificate: null),
        };
        var logger = new CapturingLogger();
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress), $$"""{"keys":[{{keyObject}}]}""");
        using var metadata = CreateMetadata(transport, logger: logger);
        var config = new Configuration.BearerIssuer { Issuer = IssuerName, MetadataAddress = MetadataAddress };
        Assert.True(BearerRouteTable.TryResolveIssuer(config, out var issuer));

        var compatible = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken);
        var refreshed = await metadata.GetSigningKeys(issuer, TestContext.Current.CancellationToken, refresh: true);
        var signer = compatibilityCase == "mismatched x5c" ? other : rsa;
        var token = SignedToken(keyId, signer, compatibilityCase == "other EC curve" ? ec : null);
        Assert.NotNull(compatible);
        var legacyKeys = new JsonWebKeySet($$"""{"keys":[{{keyObject}}]}""").GetSigningKeys();
        var legacyValidation = await Validate(token, legacyKeys);
        Assert.True(legacyValidation.IsValid, legacyValidation.Exception?.ToString());
        var validation = await Validate(token, compatible);
        Assert.True(validation.IsValid, validation.Exception?.ToString());

        Assert.NotNull(refreshed);
        Assert.Equal(("SigningKeyAllowedWithoutStrongPolicy", LogLevel.Warning), Assert.Single(logger.Entries));

        config.RequireStrongKeys = true;
        Assert.True(BearerRouteTable.TryResolveIssuer(config, out var strictIssuer));
        var strict = await metadata.GetSigningKeys(strictIssuer, TestContext.Current.CancellationToken);

        Assert.Null(strict);
        Assert.Equal(("IssuerKeySetEmpty", LogLevel.Warning), logger.Entries[^1]);
    }

    [Fact]
    public async Task should_keep_only_usable_keys_of_a_mixed_key_set()
    {
        var mixed = $$"""{"keys":[{{KeyObject(1024, "weak")}},{{KeyObject(2048, "good")}}]}""";
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress), mixed);
        using var metadata = CreateMetadata(transport);

        var keys = await metadata.GetSigningKeys(_issuer with { RequireStrongKeys = true }, TestContext.Current.CancellationToken);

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

        await refusedMetadata.GetSigningKeys(_issuer with { RestrictKeyOrigin = true }, TestContext.Current.CancellationToken);
        await weakMetadata.GetSigningKeys(_issuer with { RequireStrongKeys = true }, TestContext.Current.CancellationToken);

        Assert.Equal(
            [("IssuerKeyAddressRefused", LogLevel.Warning), ("IssuerKeySetEmpty", LogLevel.Warning)],
            logger.Entries);
    }

    [Fact]
    public async Task should_measure_the_real_modulus_size_when_it_is_padded_with_leading_zeros()
    {
        using var rsa = RSA.Create(1024);
        var key = rsa.ExportParameters(false);
        var padded = Pad(key.Modulus!, 256);

        var keys = await ReadKeys(true, RsaObject(padded, key.Exponent!, "padded"));

        Assert.Null(keys);
    }

    [Fact]
    public async Task should_refuse_a_key_whose_certificate_holds_another_public_key()
    {
        using var published = RSA.Create(2048);
        using var other = RSA.Create(2048);

        var keys = await ReadKeys(true, RsaObject(published, "mismatched", Certificate(other)));

        Assert.Null(keys);
    }

    [Fact]
    public async Task should_accept_a_key_whose_certificate_holds_the_same_public_key()
    {
        using var rsa = RSA.Create(2048);

        var keys = await ReadKeys(true, RsaObject(rsa, "matching", Certificate(rsa)));

        Assert.IsType<X509SecurityKey>(keys!.Single()).KeyId.ShouldEqual("matching");
    }

    [Fact]
    public async Task should_refuse_a_token_signed_with_an_expired_certificate_backed_key()
    {
        using var rsa = RSA.Create(2048);
        var keys = await ReadKeys(true, RsaObject(rsa, "expired", Certificate(rsa, daysUntilExpiry: -1)));
        var handler = new JsonWebTokenHandler();
        var token = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = IssuerName,
            Audience = "api",
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = "expired" }, SecurityAlgorithms.RsaSha256),
        });

        var result = await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKeys = keys,
            ValidateIssuerSigningKey = true,
            ValidIssuer = IssuerName,
            ValidAudience = "api",
        });

        Assert.IsType<SecurityTokenInvalidSigningKeyException>(result.Exception);
    }

    [Theory]
    [InlineData("""{"kty":"RSA","use":"sig","kid":"broken","n":"!!not-base64!!","e":"AQAB"}""")]
    [InlineData("""{"kty":"RSA","use":"sig","kid":"broken","n":42,"e":"AQAB"}""")]
    [InlineData("true")]
    public async Task should_skip_a_malformed_key_without_losing_the_rest_of_the_set(string malformed)
    {
        var keys = await ReadKeys(malformed, KeyObject(2048, "good"));

        keys!.Single().KeyId.ShouldEqual("good");
    }

    [Theory]
    [InlineData(1025, 3)]
    [InlineData(256, 9)]
    public async Task should_skip_an_rsa_key_with_oversized_parameters(int modulusBytes, int exponentBytes)
    {
        using var rsa = RSA.Create(2048);
        var key = rsa.ExportParameters(false);
        var modulus = Pad(key.Modulus!, modulusBytes);
        var exponent = Pad(key.Exponent!, exponentBytes);

        var keys = await ReadKeys(true, RsaObject(modulus, exponent, "oversize"), RsaObject(key.Modulus!, key.Exponent!, "good"));

        keys!.Single().KeyId.ShouldEqual("good");
    }

    [Fact]
    public async Task should_refuse_a_set_whose_only_key_is_malformed()
    {
        var keys = await ReadKeys("""{"kty":"RSA","use":"sig","kid":"broken","n":"!!not-base64!!","e":"AQAB"}""");

        Assert.Null(keys);
    }

    [Fact]
    public async Task should_accept_a_p256_key()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var keys = await ReadKeys(true, EcObject(ecdsa, "P-256", "ec"));

        keys!.Single().KeyId.ShouldEqual("ec");
    }

    [Fact]
    public async Task should_refuse_a_key_on_another_curve()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        var keys = await ReadKeys(true, EcObject(ecdsa, "P-384", "ec"));

        Assert.Null(keys);
    }

    [Fact]
    public async Task should_refuse_a_p256_key_whose_point_is_not_on_the_curve()
    {
        var coordinate = Base64UrlEncoder.Encode(new byte[32]);
        var offCurve = $$"""{"kty":"EC","use":"sig","kid":"off","crv":"P-256","x":"{{coordinate}}","y":"{{coordinate}}"}""";

        var keys = await ReadKeys(true, offCurve);

        Assert.Null(keys);
    }

    static string SignedToken(string keyId, RSA rsa, ECDsa? ec)
    {
        var header = Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { alg = ec is null ? "RS256" : "ES256", kid = keyId }));
        var payload = Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { iss = IssuerName, aud = "api", exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds() }));
        var input = $"{header}.{payload}";
        var bytes = System.Text.Encoding.UTF8.GetBytes(input);
        var signature = ec is null
            ? rsa.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : ec.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{input}.{Base64UrlEncoder.Encode(signature)}";
    }

    static Task<TokenValidationResult> Validate(string token, IEnumerable<SecurityKey> keys) => new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
    {
        IssuerSigningKeys = keys,
        ValidateIssuerSigningKey = true,
        ValidIssuer = IssuerName,
        ValidAudience = "api",
        ValidAlgorithms = BearerRouteDefaults.AllowedAlgorithms,
    });

    static Task<IReadOnlyCollection<SecurityKey>?> ReadKeys(params string[] keyObjects) => ReadKeys(false, keyObjects);

    static async Task<IReadOnlyCollection<SecurityKey>?> ReadKeys(bool requireStrongKeys, params string[] keyObjects)
    {
        using var transport = new RecordingTransport(Document(IssuerName, KeyAddress), $$"""{"keys":[{{string.Join(',', keyObjects)}}]}""");
        using var metadata = CreateMetadata(transport);
        return await metadata.GetSigningKeys(_issuer with { RequireStrongKeys = requireStrongKeys }, TestContext.Current.CancellationToken);
    }

    static byte[] Pad(byte[] value, int size)
    {
        var padded = new byte[size];
        value.CopyTo(padded, size - value.Length);
        return padded;
    }

    static string Certificate(RSA rsa, int daysUntilExpiry = 1)
    {
        var request = new CertificateRequest("CN=issuer.example.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var expiry = DateTimeOffset.UtcNow.AddDays(daysUntilExpiry);
        using var certificate = request.CreateSelfSigned(expiry.AddDays(-2), expiry);
        return Convert.ToBase64String(certificate.RawData);
    }

    static string RsaObject(RSA rsa, string keyId, string? certificate, string? algorithm = null)
    {
        var key = rsa.ExportParameters(false);
        return RsaObject(key.Modulus!, key.Exponent!, keyId, certificate, algorithm);
    }

    static string RsaObject(byte[] modulus, byte[] exponent, string keyId, string? certificate = null, string? algorithm = null) =>
        JsonSerializer.Serialize(new
        {
            kty = "RSA",
            use = "sig",
            kid = keyId,
            n = Base64UrlEncoder.Encode(modulus),
            e = Base64UrlEncoder.Encode(exponent),
            x5c = certificate is null ? null : new[] { certificate },
            alg = algorithm,
        });

    static string EcObject(ECDsa ecdsa, string curve, string keyId)
    {
        var point = ecdsa.ExportParameters(false).Q;
        return JsonSerializer.Serialize(new
        {
            kty = "EC",
            use = "sig",
            kid = keyId,
            crv = curve,
            x = Base64UrlEncoder.Encode(point.X),
            y = Base64UrlEncoder.Encode(point.Y),
        });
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
