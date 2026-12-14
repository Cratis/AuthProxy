// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware.given;

/// <summary>
/// Reusable context that drives <see cref="InviteMiddleware"/> through its Phase-2 (post-login)
/// invite exchange using a <em>real</em> <see cref="InviteTokenValidator"/> and a signed invite token,
/// so re-validation and email binding are actually exercised. Concrete specs set the pending invite
/// cookie and the authenticated user in their own <c language="text">Establish</c>, then invoke the middleware.
/// </summary>
public class an_invite_exchange : Specification
{
    protected const string ExchangeUrl = "http://studio/internal/invites/exchange";
    protected const string Issuer = "test-issuer";
    protected const string Audience = "test-audience";

    protected RsaSecurityKey _signingKey;
    protected InviteMiddleware _middleware;
    protected DefaultHttpContext _context;
    protected IErrorPageProvider _errorPageProvider;
    protected bool _nextCalled;
    protected bool _exchangeCalled;
    protected string _exchangeRequestBody = string.Empty;

    /// <summary>
    /// Gets the invite-token claim that carries the invited email. Empty by default (enforcement off);
    /// enforcement specs override this to opt in, matching the production opt-in default.
    /// </summary>
    protected virtual string InviteEmailClaim => string.Empty;

    /// <summary>
    /// Gets a value indicating whether strict recipient binding is on. The binding specs in this folder exercise
    /// the opt-in, so it is on whenever a claim is named; specs for the default override it to <see langword="false"/>.
    /// </summary>
    protected virtual bool RequireVerifiedEmail => !string.IsNullOrEmpty(InviteEmailClaim);

    /// <summary>
    /// Configures authentication providers needed by a concrete exchange specification.
    /// </summary>
    /// <param name="configuration">The root configuration to enrich.</param>
    protected virtual void ConfigureAuthentication(C.AuthProxy configuration)
    {
    }

    protected virtual InviteMiddleware CreateMiddleware(
        C.AuthProxy configuration,
        IOptionsMonitor<C.AuthProxy> optionsMonitor,
        IHttpClientFactory httpClientFactory) =>
        new(
            _ =>
            {
                _nextCalled = true;
                return Task.CompletedTask;
            },
            new InviteTokenValidator(optionsMonitor, Substitute.For<IInvitationTokenKeys>()),
            optionsMonitor,
            EmptyAuthConfig(),
            Substitute.For<ITenantResolver>(),
            httpClientFactory,
            _errorPageProvider,
            Substitute.For<ILogger<InviteMiddleware>>());

    void Establish()
    {
        var (privateKey, publicKeyPem) = TokenFixture.GenerateKeyPair();
        _signingKey = privateKey;

        var config = new C.AuthProxy
        {
            Invite = new C.Invite
            {
                PublicKeyPem = publicKeyPem,
                Issuer = Issuer,
                Audience = Audience,
                ExchangeUrl = ExchangeUrl,
                EmailClaim = InviteEmailClaim,
                RequireVerifiedEmail = RequireVerifiedEmail,
            }
        };
        ConfigureAuthentication(config);
        var optionsMonitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        optionsMonitor.CurrentValue.Returns(config);

        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(new CapturingHandler(this)));

        _errorPageProvider = Substitute.For<IErrorPageProvider>();
        _errorPageProvider
            .WriteErrorPageAsync(Arg.Any<HttpContext>(), Arg.Any<string>(), Arg.Any<int>(), Arg.Any<IReadOnlyDictionary<string, string>>())
            .Returns(Task.CompletedTask);

        _middleware = CreateMiddleware(config, optionsMonitor, httpClientFactory);

        _context = new DefaultHttpContext();
        _context.Request.Path = "/";
    }

    /// <summary>
    /// Creates a signed invite token, overriding the signing key or standard claims when a test
    /// needs to forge, expire, or otherwise diverge from a valid token.
    /// </summary>
    /// <param name="signingKey">The key to sign with; defaults to the configured (trusted) key.</param>
    /// <param name="issuer">The <c language="text">iss</c> claim; defaults to the expected issuer.</param>
    /// <param name="audience">The <c language="text">aud</c> claim; defaults to the expected audience.</param>
    /// <param name="expires">The expiry time; defaults to one hour from now.</param>
    /// <param name="notBefore">The earliest valid time; defaults to one minute ago.</param>
    /// <param name="claims">Additional claims to embed in the token.</param>
    /// <returns>The compact-serialized signed JWT.</returns>
    protected string CreateSignedToken(
        RsaSecurityKey? signingKey = null,
        string issuer = Issuer,
        string audience = Audience,
        DateTime? expires = null,
        DateTime? notBefore = null,
        IEnumerable<Claim>? claims = null) =>
        TokenFixture.CreateToken(signingKey ?? _signingKey, issuer, audience, expires, notBefore, claims);

    /// <summary>
    /// Marks the request as authenticated, always carrying a <c language="text">sub</c> claim plus any supplied claims.
    /// </summary>
    /// <param name="claims">Additional claims (e.g. <c language="text">email</c>, <c language="text">email_verified</c>) for the account.</param>
    protected void GivenAuthenticatedUserWith(params Claim[] claims) =>
        _context.User = new ClaimsPrincipal(new ClaimsIdentity(claims.Prepend(new Claim("sub", "user-123")), "aad"));

    /// <summary>
    /// Places the given token in the pending invite cookie and establishes the session that answered this
    /// invitation's own challenge, exactly as a Phase-2 request arrives once the provider has signed the
    /// caller in for the invitation.
    /// </summary>
    /// <param name="token">The token to carry in the <c language="text">.cratis-invite</c> cookie.</param>
    protected void GivenPendingInviteCookie(string token)
    {
        _context.Request.Headers.Cookie = $"{Cookies.InviteToken}={token}";
        InvitationSessionFixture.GivenSessionEstablishedByTheInvitation(_context, token);
    }

    /// <summary>
    /// Places the given token in the pending invite cookie while the caller is signed in from before the
    /// invitation was ever opened — the browser that already had a session with another provider.
    /// </summary>
    /// <param name="token">The token to carry in the <c language="text">.cratis-invite</c> cookie.</param>
    protected void GivenPendingInviteCookieOnAPreExistingSession(string token)
    {
        _context.Request.Headers.Cookie = $"{Cookies.InviteToken}={token}";
        InvitationSessionFixture.GivenSessionEstablishedBeforeTheInvitation(_context);
    }

    /// <summary>
    /// Places the given token in the pending invite cookie while the caller's session was issued after the
    /// invitation came into existence but carries no invitation binding.
    /// </summary>
    /// <param name="token">The token to carry in the <c language="text">.cratis-invite</c> cookie.</param>
    protected void GivenPendingInviteCookieOnASessionWithoutTheInvitationBinding(string token)
    {
        _context.Request.Headers.Cookie = $"{Cookies.InviteToken}={token}";
        InvitationSessionFixture.GivenSessionEstablishedAfterTheInvitationWithoutItsBinding(_context);
    }

    static IOptionsMonitor<C.Authentication> EmptyAuthConfig()
    {
        var monitor = Substitute.For<IOptionsMonitor<C.Authentication>>();
        monitor.CurrentValue.Returns(new C.Authentication());
        return monitor;
    }

    sealed class CapturingHandler(an_invite_exchange owner) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            owner._exchangeCalled = true;
            if (request.Content is not null)
            {
                owner._exchangeRequestBody = await request.Content.ReadAsStringAsync(cancellationToken);
            }

            return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        }
    }
}
