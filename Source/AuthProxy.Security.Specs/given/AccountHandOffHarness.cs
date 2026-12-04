// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.Security.given;

/// <summary>
/// The running proxy with an OpenID Connect provider and the expected-account check configured, driven through the
/// whole hand-off: the login endpoint presenting a signed envelope, the provider returning whichever account the
/// harness decides, and the real callback handling.
/// </summary>
/// <remarks>
/// Only the identity provider's own endpoints are stood in for. The envelope is really signed and really verified, the
/// remote handler, its state protection, the ticket-received handling and the cookie scheme are the production ones.
/// </remarks>
public class AccountHandOffHarness : SessionCookieHarness
{
    /// <summary>The name of the OpenID Connect provider the hand-off targets.</summary>
    public const string OidcProviderName = "Oidc Idp";

    /// <summary>The scheme of <see cref="OidcProviderName"/>.</summary>
    public const string OidcProviderScheme = "oidc-idp";

    /// <summary>The configured canonical provider key of that provider.</summary>
    public const string ProviderKey = "oidc-idp-key";

    /// <summary>The subject of the account the hand-off expects.</summary>
    public const string ExpectedSubject = "account-a-subject";

    /// <summary>The subject of another account the browser's provider session defaults to.</summary>
    public const string OtherSubject = "account-b-subject";

    /// <summary>The address the envelope discloses for the expected account.</summary>
    public const string ExpectedAddress = "account.a@example.test";

    const string OidcIssuer = "https://oidc.test";
    const string OidcClientId = "oidc-client";
    const string OidcAuthorizationEndpoint = "https://oidc.test/authorize";
    const string EnvelopeIssuer = "urn:cratis:ante:security-spec";
    const string EnvelopeAudience = "urn:cratis:ante:security-spec:host";

    readonly RSA _oidcKey = RSA.Create(2048);
    readonly RSA _envelopeKey = RSA.Create(2048);
    readonly RSA _forgedKey = RSA.Create(2048);

    string _nonce = string.Empty;
    string _returnedSubject = ExpectedSubject;

    /// <summary>Gets everything this deployment logged, at every level.</summary>
    public CapturedLogs AllLogs { get; } = new(LogLevel.Trace);

    /// <summary>
    /// Mints the envelope a hand-off presents for the expected account.
    /// </summary>
    /// <param name="subject">The subject the hand-off expects.</param>
    /// <param name="hint">The address the envelope discloses, or null to disclose none.</param>
    /// <param name="forged">Whether to sign with a key the deployment does not trust.</param>
    /// <returns>The compact JWS.</returns>
    public string Envelope(string subject = ExpectedSubject, string? hint = ExpectedAddress, bool forged = false)
    {
        var issuedAt = DateTime.UtcNow.AddSeconds(-5);
        var claims = new Dictionary<string, object>
        {
            ["purpose"] = "account-hand-off",
            ["provider"] = ProviderKey,
            ["sub"] = subject,
            ["jti"] = Guid.NewGuid().ToString("N")
        };
        if (hint is not null)
        {
            claims["login_hint"] = hint;
        }

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = EnvelopeIssuer,
            Audience = EnvelopeAudience,
            IssuedAt = issuedAt,
            NotBefore = issuedAt,
            Expires = issuedAt.AddMinutes(2),
            Claims = claims,
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(forged ? _forgedKey : _envelopeKey) { KeyId = "hand-off-key" },
                SecurityAlgorithms.RsaSha256)
        });
    }

    /// <summary>
    /// Plays one whole hand-off: the login endpoint, the provider returning an account, and the callback.
    /// </summary>
    /// <param name="handOff">What the hand-off presents and what the provider returns.</param>
    /// <returns>The outcome of the login request and of the callback.</returns>
    public async Task<HandOffOutcome> HandOff(HandOffRequest handOff)
    {
        using var client = CreateSecurityClient();
        var query = new Dictionary<string, string?>(StringComparer.Ordinal) { ["returnUrl"] = "/" };
        if (handOff.Envelope is not null)
        {
            query[Authentication.ExpectedAccountBinding.QueryKey] = handOff.Envelope;
        }

        if (handOff.LoginHint is not null)
        {
            query["login_hint"] = handOff.LoginHint;
        }

        var login = await client.SendAsync(Request(
            ConsoleHost,
            QueryHelpers.AddQueryString($"{WellKnownPaths.LoginPrefix}/{OidcProviderScheme}", query),
            [.. handOff.Cookies]));

        if (login.Headers.Location?.IsAbsoluteUri != true)
        {
            return new HandOffOutcome { Login = login, Callback = null, Authorization = null };
        }

        var authorization = QueryHelpers.ParseQuery(login.Headers.Location.Query);
        _nonce = authorization.TryGetValue("nonce", out var nonce) ? nonce.ToString() : string.Empty;
        _returnedSubject = handOff.ReturnedSubject;

        var callback = await client.SendAsync(Request(
            ConsoleHost,
            $"/signin-{OidcProviderScheme}?code=test-code&state={Uri.EscapeDataString(authorization["state"].ToString())}",
            [.. SessionFrom(login)]));

        return new HandOffOutcome { Login = login, Callback = callback, Authorization = authorization };
    }

    /// <summary>
    /// Reads the properties of the ticket a response's session cookie holds.
    /// </summary>
    /// <param name="response">The response to read.</param>
    /// <returns>The properties, or <see langword="null"/> when no session was issued.</returns>
    public AuthenticationProperties? TicketOf(HttpResponseMessage response)
    {
        var session = SetCookies(response).FirstOrDefault(_ => IsSettingOf(new() { Header = _, Name = CookieName }));
        if (session is null)
        {
            return null;
        }

        var value = Uri.UnescapeDataString(session.Split(';')[0][(CookieName.Length + 1)..]);
        var options = Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
            .Get(CookieAuthenticationDefaults.AuthenticationScheme);
        return options.TicketDataFormat.Unprotect(value)?.Properties;
    }

    /// <inheritdoc/>
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        builder
            .UseSetting($"{C.Authentication.SectionKey}:OidcProviders:0:Name", OidcProviderName)
            .UseSetting($"{C.Authentication.SectionKey}:OidcProviders:0:Authority", OidcIssuer)
            .UseSetting($"{C.Authentication.SectionKey}:OidcProviders:0:ClientId", OidcClientId)
            .UseSetting($"{C.Authentication.SectionKey}:OidcProviders:0:ClientSecret", "oidc-secret")
            .UseSetting($"{C.Authentication.SectionKey}:OidcProviders:0:CanonicalIdentity:ProviderKey", ProviderKey)
            .UseSetting($"{C.Authentication.SectionKey}:OidcProviders:0:CanonicalIdentity:SubjectClaimType", "sub")
            .ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{C.AuthProxy.SectionKey}:SignIn:ExpectedAccount:PublicKeyPem"] = _envelopeKey.ExportSubjectPublicKeyInfoPem(),
                [$"{C.AuthProxy.SectionKey}:SignIn:ExpectedAccount:Issuer"] = EnvelopeIssuer,
                [$"{C.AuthProxy.SectionKey}:SignIn:ExpectedAccount:Audience"] = EnvelopeAudience
            }))
            .ConfigureLogging(logging => logging.AddProvider(AllLogs))
            .ConfigureTestServices(services => services.PostConfigure<OpenIdConnectOptions>(OidcProviderScheme, options =>
            {
                var configuration = new OpenIdConnectConfiguration
                {
                    Issuer = OidcIssuer,
                    AuthorizationEndpoint = OidcAuthorizationEndpoint,
                    TokenEndpoint = $"{OidcIssuer}/token",
                };
                configuration.SigningKeys.Add(new RsaSecurityKey(_oidcKey.ExportParameters(false)) { KeyId = "oidc-key" });
                options.Configuration = configuration;
                options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
                options.RequireHttpsMetadata = false;
                options.Backchannel = new HttpClient(new OidcTokenEndpoint(this)) { Timeout = TimeSpan.FromSeconds(10) };
            }));
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            _oidcKey.Dispose();
            _envelopeKey.Dispose();
            _forgedKey.Dispose();
        }
    }

    string CreateIdentityToken() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = OidcIssuer,
        Audience = OidcClientId,
        Expires = DateTime.UtcNow.AddMinutes(5),
        NotBefore = DateTime.UtcNow.AddMinutes(-1),
        IssuedAt = DateTime.UtcNow,
        Claims = new Dictionary<string, object> { ["sub"] = _returnedSubject, ["nonce"] = _nonce },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(_oidcKey) { KeyId = "oidc-key" }, SecurityAlgorithms.RsaSha256)
    });

    /// <summary>
    /// Describes one hand-off: what it presents, and which account the provider decides to return.
    /// </summary>
    public sealed record HandOffRequest
    {
        /// <summary>Gets the presented envelope, or null to present none.</summary>
        public string? Envelope { get; init; }

        /// <summary>Gets the presented login hint, or null to present none.</summary>
        public string? LoginHint { get; init; }

        /// <summary>Gets the subject the identity provider returns.</summary>
        public string ReturnedSubject { get; init; } = ExpectedSubject;

        /// <summary>Gets the cookies the browser already holds.</summary>
        public IReadOnlyList<string> Cookies { get; init; } = [];
    }

    /// <summary>
    /// What one hand-off produced.
    /// </summary>
    public sealed record HandOffOutcome
    {
        /// <summary>Gets the answer to the login request.</summary>
        public required HttpResponseMessage Login { get; init; }

        /// <summary>Gets the answer to the provider callback, or null when no handshake started.</summary>
        public required HttpResponseMessage? Callback { get; init; }

        /// <summary>Gets the authorization request the provider was sent, or null when none was.</summary>
        public required IDictionary<string, Microsoft.Extensions.Primitives.StringValues>? Authorization { get; init; }
    }

    sealed class OidcTokenEndpoint(AccountHandOffHarness harness) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["id_token"] = harness.CreateIdentityToken(),
                ["access_token"] = "test-access-token",
                ["token_type"] = "Bearer",
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
