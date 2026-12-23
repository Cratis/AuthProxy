// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Scenarios.when_an_authorization_server_shares_the_application_origin;

/// <summary>
/// Scenario: a person who has signed in at the proxy reaches the authorization endpoint. The request must be forwarded to
/// the authorization server, which is what lets it take the person from the proxy instead of asking again.
/// </summary>
public class and_the_caller_is_signed_in : IClassFixture<and_the_caller_is_signed_in.SignedInFactory>, IAsyncLifetime
{
    readonly SignedInFactory _factory;
    HttpResponseMessage? _authorize;

    /// <summary>Initializes a new instance of the <see cref="and_the_caller_is_signed_in"/> class.</summary>
    /// <param name="factory">The shared application factory.</param>
    public and_the_caller_is_signed_in(SignedInFactory factory) => _factory = factory;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        using var client = _factory.CreateTestClient();
        _authorize = await client.SendAsync(AuthProxyFactory.BrowserNavigation("/connect/authorize?client_id=x&response_type=code"));
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    // The test destination does not exist, so reaching the forwarder surfaces as 502.
    [Fact] public void should_forward_the_authorization_request() => Assert.Equal(HttpStatusCode.BadGateway, _authorize!.StatusCode);

    /// <summary>The host with a caller who has a session.</summary>
    public class SignedInFactory : AuthProxyFactory
    {
        /// <inheritdoc/>
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.ConfigureTestServices(services =>
                services.AddAuthentication(SignedInHandler.Scheme)
                    .AddScheme<AuthenticationSchemeOptions, SignedInHandler>(SignedInHandler.Scheme, _ => { }));
        }
    }

    /// <summary>Authenticates every request.</summary>
    /// <param name="options">The options monitor.</param>
    /// <param name="logger">The logger factory.</param>
    /// <param name="encoder">The URL encoder.</param>
    public class SignedInHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        System.Text.Encodings.Web.UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        /// <summary>The scheme name.</summary>
        public const string Scheme = "SignedInTestScheme";

        /// <inheritdoc/>
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var identity = new ClaimsIdentity([new Claim("oid", "user-id")], Scheme);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme)));
        }
    }
}
