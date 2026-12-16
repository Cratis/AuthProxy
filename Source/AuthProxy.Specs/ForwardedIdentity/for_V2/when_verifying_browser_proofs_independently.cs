// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cratis.AuthProxy.ForwardedIdentity.for_V2;

public class when_verifying_browser_proofs_independently : Specification
{
    static readonly Dictionary<string, Action<HttpRequestMessage>> _attacks = new(StringComparer.Ordinal)
    {
        ["tenant"] = request => Replace(request, "x-workforce-tenant", "other"),
        ["principal"] = request => Replace(request, "x-ms-client-principal-id", "other"),
        ["credential"] = request => Replace(request, "x-cratis-credential-id", Guid.NewGuid().ToString("D")),
        ["time"] = request => Replace(request, "x-cratis-auth-time", "1700000001"),
        ["actor"] = request => request.Headers.Add("x-cratis-act", "e30"),
        ["path"] = request => request.RequestUri = new("https://backend.example/changed"),
        ["method"] = request => request.Method = HttpMethod.Post,
        ["duplicate"] = request => request.Headers.TryAddWithoutValidation("x-workforce-tenant", "second"),
        ["signature"] = request => Replace(request, "x-cratis-forwarded-identity-signature", "v1.old-proof"),
        ["removed"] = request => request.Headers.Remove("x-ms-client-principal-id"),
        ["audience"] = _ => { }
    };

    static BrowserProofVerifier Verifier(BrowserSessionFixture fixture, string? audience = null, string? keyId = null, byte[]? publicKey = null, DateTimeOffset? now = null)
    {
        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(Convert.FromBase64String(fixture.Settings.PrivateKeyPkcs8Base64), out _);
        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            [keyId ?? fixture.Settings.KeyId] = publicKey ?? key.ExportSubjectPublicKeyInfo()
        };
        return new(audience ?? fixture.Settings.Audience, fixture.Settings.TenantHeader, keys, now);
    }

    static void Replace(HttpRequestMessage request, string name, string value)
    {
        request.Headers.Remove(name);
        request.Headers.Add(name, value);
    }

    [Fact]
    public void should_accept_a_real_session_proof_using_only_the_receivers_public_key_and_configuration()
    {
        using var fixture = new BrowserSessionFixture();
        using var request = fixture.Request();
        Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, fixture.Signer.Sign(request, when_signing_with_explicit_trusted_context.Target()));
        var verifier = Verifier(fixture);
        Assert.True(verifier.Accept(request));
        Assert.False(verifier.Accept(request));
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("principal")]
    [InlineData("credential")]
    [InlineData("time")]
    [InlineData("actor")]
    [InlineData("path")]
    [InlineData("method")]
    [InlineData("audience")]
    [InlineData("duplicate")]
    [InlineData("signature")]
    [InlineData("removed")]
    public void should_reject_hostile_changes_without_using_the_producers_canonicalizer(string attack)
    {
        using var fixture = new BrowserSessionFixture();
        using var request = fixture.Request();
        Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, fixture.Signer.Sign(request, when_signing_with_explicit_trusted_context.Target()));
        _attacks[attack](request);
        Assert.False(Verifier(fixture, audience: attack == "audience" ? "other-app" : null).Accept(request));
    }

    [Theory]
    [InlineData(-120)]
    [InlineData(120)]
    public void should_reject_correctly_signed_stale_and_future_proofs(int offsetSeconds)
    {
        using var fixture = new BrowserSessionFixture();
        using var request = fixture.Request();
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["app"] = new() { ForwardedIdentity = fixture.Settings } } });
        var issued = DateTimeOffset.UtcNow.AddSeconds(offsetSeconds);
        using var signer = new ForwardedIdentitySigner(monitor, new FixedTime(issued), NullLogger<ForwardedIdentitySigner>.Instance, fixture.Accessor);
        Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, signer.Sign(request, when_signing_with_explicit_trusted_context.Target()));
        Assert.True(Verifier(fixture, now: issued).Accept(request));
        Assert.False(Verifier(fixture).Accept(request));
    }

    [Fact]
    public void should_reject_a_wrong_key_identifier_and_a_foreign_public_key()
    {
        using var fixture = new BrowserSessionFixture();
        using var request = fixture.Request();
        Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, fixture.Signer.Sign(request, when_signing_with_explicit_trusted_context.Target()));
        Assert.True(Verifier(fixture).Accept(request));
        Assert.False(Verifier(fixture, keyId: "another-key").Accept(request));
        using var foreign = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var verifier = Verifier(fixture, publicKey: foreign.ExportSubjectPublicKeyInfo());
        Assert.False(verifier.Accept(request));
    }

    [Fact]
    public void should_refuse_an_on_behalf_request_even_with_a_valid_browser_cookie()
    {
        using var fixture = new BrowserSessionFixture();
        using var request = fixture.Request();
        fixture.Context.SetOnBehalf(new(null!, new ClientPrincipal(), "actor", Substitute.For<IOnBehalfAttestations>()));
        Assert.Equal(ForwardedIdentitySigningOutcome.Refused, fixture.Signer.Sign(request, when_signing_with_explicit_trusted_context.Target()));
        Assert.False(Verifier(fixture).Accept(request));
    }

    [Fact]
    public async Task should_strip_attacker_ingress_headers_before_issuing_an_independently_verifiable_proof()
    {
        using var fixture = new BrowserSessionFixture();
        var config = new C.AuthProxy { Services = new Dictionary<string, C.Service> { ["app"] = new() { ForwardedIdentity = fixture.Settings } } };
        fixture.Context.Request.Headers[Headers.PrincipalId] = "attacker";
        fixture.Context.Request.Headers[Headers.ForwardedIdentitySignature] = "v2.attacker";
        fixture.Context.Request.Headers["x-cratis-subject"] = "attacker";
        fixture.Context.Request.Headers["x-workforce-tenant"] = "attacker";
        fixture.Context.Request.Headers["x_workforce_tenant"] = "attacker";
        var ingress = new ApplicationBuilder(fixture.Context.RequestServices);
        ingress.Use(async (context, next) =>
        {
            // The ingress boundary, followed by the gateway's trusted identity projection and signing.
            SpoofableHeaders.Strip(context.Request.Headers);
            ForwardedIdentityTenantHeader.Strip(context.Request.Headers, config);
            await next(context);
        });
        ingress.Run(context =>
        {
            Assert.False(context.Request.Headers.ContainsKey(Headers.PrincipalId));
            Assert.False(context.Request.Headers.ContainsKey(Headers.ForwardedIdentitySignature));
            Assert.False(context.Request.Headers.ContainsKey("x-cratis-subject"));
            Assert.False(context.Request.Headers.ContainsKey("x-workforce-tenant"));
            Assert.False(context.Request.Headers.ContainsKey("x_workforce_tenant"));
            using var request = fixture.Request();
            foreach (var header in context.Request.Headers) request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            Assert.Equal(ForwardedIdentitySigningOutcome.SignatureCreated, fixture.Signer.Sign(request, when_signing_with_explicit_trusted_context.Target()));
            Assert.True(Verifier(fixture).Accept(request));
            return Task.CompletedTask;
        });
        await ingress.Build()(fixture.Context);
    }

    sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
