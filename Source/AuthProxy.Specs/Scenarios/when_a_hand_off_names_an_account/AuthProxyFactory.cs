// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Scenarios.when_a_hand_off_names_an_account;

/// <summary>
/// A running proxy with one OIDC provider, whose challenge is captured rather than performed, so a scenario can read
/// exactly what the login endpoint bound for the identity provider.
/// </summary>
public class AuthProxyFactory : WebApplicationFactory<Program>
{
    /// <summary>The provider scheme the hand-off targets.</summary>
    public const string ProviderScheme = "google";

    readonly ChallengeCaptureAuthenticationService _captureService = new();

    /// <summary>Gets the authentication properties of the last captured challenge, if any.</summary>
    public AuthenticationProperties? CapturedProperties => _captureService.CapturedProperties;

    /// <summary>Gets whether a challenge was started at all.</summary>
    public bool Challenged => _captureService.Challenged;

    /// <summary>Forgets what was captured, so each case reads its own challenge.</summary>
    public void Reset() => _captureService.Reset();

    /// <summary>Creates a test HTTP client that does not follow redirects.</summary>
    /// <returns>A configured <see cref="HttpClient"/>.</returns>
    public HttpClient CreateTestClient() => CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    /// <inheritdoc/>
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            [$"{C.Authentication.SectionKey}:OidcProviders:0:Name"] = "Google",
            [$"{C.Authentication.SectionKey}:OidcProviders:0:Authority"] = "https://accounts.google.com",
            [$"{C.Authentication.SectionKey}:OidcProviders:0:ClientId"] = "client-id",
            [$"{C.Authentication.SectionKey}:OidcProviders:0:ClientSecret"] = "client-secret"
        }));

        builder.ConfigureTestServices(services => services.AddSingleton<IAuthenticationService>(_captureService));
    }

    sealed class ChallengeCaptureAuthenticationService : IAuthenticationService
    {
        public AuthenticationProperties? CapturedProperties { get; private set; }

        public bool Challenged { get; private set; }

        public void Reset()
        {
            CapturedProperties = null;
            Challenged = false;
        }

        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme) =>
            Task.FromResult(AuthenticateResult.NoResult());

        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
        {
            Challenged = true;
            CapturedProperties = properties;
            context.Response.StatusCode = StatusCodes.Status302Found;
            context.Response.Headers.Location = "https://accounts.google.com/o/oauth2/v2/auth";
            return Task.CompletedTask;
        }

        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        }

        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties) =>
            Task.CompletedTask;

        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) =>
            Task.CompletedTask;
    }
}
