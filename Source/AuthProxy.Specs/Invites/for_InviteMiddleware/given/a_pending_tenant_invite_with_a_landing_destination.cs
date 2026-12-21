// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware.given;

/// <summary>
/// Reusable context for an authenticated person whose session established a pending tenant invitation, driven through
/// <see cref="InviteMiddleware"/> with a signed token that names a landing destination.
/// </summary>
public class a_pending_tenant_invite_with_a_landing_destination : Specification
{
    protected const string LobbyUrl = "http://lobby-service/";
    protected const string TenantClaimType = "tenant_id";
    protected const string LandingClaimType = "landing_destination";
    protected const string LandingDestination = "/projects/42";
    protected const string TokenTenantId = "tenant-a";

    protected DefaultHttpContext _context;
    protected bool _nextCalled;
    protected InviteMiddleware _middleware;

    /// <summary>Gets the tenant the request resolves to.</summary>
    protected virtual string ResolvedTenantId => TokenTenantId;

    /// <summary>Gets the configured landing destination claim name.</summary>
    protected virtual string ConfiguredLandingClaim => LandingClaimType;

    /// <summary>Gets the destination used when the tenant matches.</summary>
    protected virtual C.InvitationCompletionDestination MatchingDestination => C.InvitationCompletionDestination.ReturnUrl;

    void Establish()
    {
        var token = TokenFixture.CreateToken(
            TokenFixture.GenerateKeyPair().PrivateKey,
            additionalClaims: [new Claim(LandingClaimType, LandingDestination)]);

        var tokenValidator = Substitute.For<IInviteTokenValidator>();
        tokenValidator.TryGetClaim(Arg.Any<string>(), TenantClaimType, out Arg.Any<string>())
            .Returns(x =>
            {
                x[2] = TokenTenantId;
                return true;
            });

        var config = new C.AuthProxy
        {
            Invite = new C.Invite
            {
                ExchangeUrl = "http://studio/internal/invites/exchange",
                TenantClaim = TenantClaimType,
                LandingDestinationClaim = ConfiguredLandingClaim,
                MatchingTenantInvitationDestination = MatchingDestination,
                Lobby = new C.Service
                {
                    Frontend = new C.ServiceEndpoint { BaseUrl = LobbyUrl }
                }
            }
        };
        var optionsMonitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        optionsMonitor.CurrentValue.Returns(config);

        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(
            new HttpClient(new FakeHttpMessageHandler(HttpStatusCode.OK)));

        var authConfig = Substitute.For<IOptionsMonitor<C.Authentication>>();
        authConfig.CurrentValue.Returns(new C.Authentication());

        _middleware = new InviteMiddleware(
            _ =>
            {
                _nextCalled = true;
                return Task.CompletedTask;
            },
            tokenValidator,
            optionsMonitor,
            authConfig,
            Substitute.For<ITenantResolver>(),
            httpClientFactory,
            Substitute.For<IErrorPageProvider>(),
            Substitute.For<ILogger<InviteMiddleware>>());

        _context = new DefaultHttpContext();
        _context.Request.Path = "/";
        _context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "user-123")], "aad"));
        _context.Request.Headers.Cookie = $"{Cookies.InviteToken}={token}";
        InvitationSessionFixture.GivenSessionEstablishedByTheInvitation(_context, token);
        _context.Items[TenancyMiddleware.TenantIdItemKey] = ResolvedTenantId;
    }
}
