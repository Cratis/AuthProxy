// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography;
using System.Text;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.given;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.Invites.for_InviteMiddleware.given;

public class an_attested_invite_completion : Specification
{
    protected const string ExchangeUrl = "https://lobby.example.com/_invite/exchange";
    protected const string InviteIssuer = "invite-authority";
    protected const string InviteAudience = "authproxy";
    protected const string TenantId = "hive-consulting";
    protected const string InvitationId = "invite-42";
    protected const string Transaction = "transaction-value";
    protected const string Challenge = "challenge-value";
    protected const string CapabilityHash = "capability-hash";
    protected const string Email = "invitee@example.com";

    protected DefaultHttpContext _context;
    protected InviteMiddleware _middleware;
    protected RecordingAttestationIssuer _attestationIssuer;
    protected RecordingHandler _handler;
    protected IErrorPageProvider _errorPageProvider;
    protected RecordingLogger<InviteMiddleware> _logger;
    protected string _inviteToken;
    protected bool _nextCalled;

    protected virtual bool InvitationCompletionEnabled => true;
    protected virtual bool InvitationIdentityBindingCompletionEnabled => false;
    protected virtual bool IncludeVerifiedEmailClaims => true;

    /// <summary>Gets a value indicating whether strict recipient binding is on; the default is off, these specs cover the opt-in.</summary>
    protected virtual bool RequireVerifiedEmail => true;
    protected virtual IReadOnlyList<Claim> InvitationClaims => [new(InvitationAttestationClaims.Email, Email)];

    /// <summary>Gets the challenge the established session actually answered.</summary>
    protected virtual string SessionChallenge => Challenge;

    /// <summary>
    /// Gets the invited-email claim type the options monitor starts publishing the moment the completion
    /// awaits the session, or <see langword="null"/> to keep publishing the staged configuration.
    /// </summary>
    protected virtual string? ReloadedEmailClaimDuringSession => null;

    /// <summary>
    /// Gets a value indicating whether the options monitor stops publishing any invite configuration at all
    /// the moment the completion awaits the session.
    /// </summary>
    protected virtual bool RemovesInviteDuringSession => false;

    void Establish()
    {
        var (inviteSigningKey, publicKeyPem) = TokenFixture.GenerateKeyPair();
        C.AuthProxy CreateConfiguration(string emailClaim) => new()
        {
            Invite = new C.Invite
            {
                PublicKeyPem = publicKeyPem,
                Issuer = InviteIssuer,
                Audience = InviteAudience,
                TenantClaim = InvitationAttestationClaims.TenantId,
                EmailClaim = emailClaim,
                RequireVerifiedEmail = RequireVerifiedEmail,
                ExchangeUrl = ExchangeUrl,
                StageUrl = "https://lobby.example.com/_invite/stage",
                Attestation = new C.InvitationAttestation(),
            }
        };

        var published = CreateConfiguration(InvitationAttestationClaims.Email);
        var inviteOptions = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        inviteOptions.CurrentValue.Returns(_ => published);

        var authentication = new C.Authentication
        {
            OAuthProviders =
            [
                new C.OAuthProvider
                {
                    Name = "Workforce",
                    CanonicalIdentity = new C.CanonicalIdentity
                    {
                        InvitationCompletionEnabled = InvitationCompletionEnabled,
                        InvitationIdentityBindingCompletionEnabled = InvitationIdentityBindingCompletionEnabled,
                        ProviderKey = "workforce",
                        SubjectClaimType = "provider_sub",
                        Issuer = "https://identity.example.com",
                    }
                }
            ]
        };
        var authenticationOptions = Substitute.For<IOptionsMonitor<C.Authentication>>();
        authenticationOptions.CurrentValue.Returns(authentication);

        var principal = CreatePrincipal();
        var properties = CreateSessionProperties();

        // The only await between resolving the entry state and issuing the attestation. A configuration
        // reload published here is the exact race a completion stage that re-reads configuration loses.
        var authenticationService = Substitute.For<IAuthenticationService>();
        authenticationService.AuthenticateAsync(Arg.Any<HttpContext>(), CookieAuthenticationDefaults.AuthenticationScheme)
            .Returns(_ =>
            {
                if (RemovesInviteDuringSession)
                {
                    published = new C.AuthProxy();
                }
                else if (ReloadedEmailClaimDuringSession is { } reloadedEmailClaim)
                {
                    published = CreateConfiguration(reloadedEmailClaim);
                }

                return AuthenticateResult.Success(new AuthenticationTicket(principal, properties, CookieAuthenticationDefaults.AuthenticationScheme));
            });

        _context = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection()
                .AddSingleton<IAuthenticationService>(authenticationService)
                .BuildServiceProvider(),
        };
        _context.Request.Path = "/";

        var protector = EstablishInvitationSession(inviteSigningKey, properties);
        EstablishMiddleware(inviteOptions, authenticationOptions, protector);
    }

    IInvitationEntryStateProtector EstablishInvitationSession(RsaSecurityKey inviteSigningKey, AuthenticationProperties properties)
    {
        var token = TokenFixture.CreateToken(
            inviteSigningKey,
            InviteIssuer,
            InviteAudience,
            additionalClaims:
            [
                new Claim(JwtRegisteredClaimNames.Jti, InvitationId),
                new Claim(InvitationAttestationClaims.TenantId, TenantId),
                .. InvitationClaims,
            ]);
        _inviteToken = token;
        properties.Items[InvitationAuthenticationState.CapabilityHashStateKey] = ComputeHash(token);
        _context.Request.Headers.Cookie = $"{Cookies.InviteToken}={token}; {Cookies.InvitationEntryState}=protected-state";
        InvitationSessionFixture.GivenSessionEstablishedByTheInvitation(_context, token);

        var protector = Substitute.For<IInvitationEntryStateProtector>();
        protector.TryUnprotect("protected-state", out Arg.Any<InvitationEntryState>())
            .Returns(callInfo =>
            {
                callInfo[1] = new InvitationEntryState(
                    TenantId,
                    InvitationId,
                    Transaction,
                    Challenge,
                    ComputeHash(token),
                    DateTimeOffset.UtcNow.AddMinutes(10));
                return true;
            });
        return protector;
    }

    void EstablishMiddleware(
        IOptionsMonitor<C.AuthProxy> inviteOptions,
        IOptionsMonitor<C.Authentication> authenticationOptions,
        IInvitationEntryStateProtector protector)
    {
        _attestationIssuer = new();
        _handler = new();
        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient(_handler));
        _errorPageProvider = Substitute.For<IErrorPageProvider>();
        _errorPageProvider.WriteErrorPageAsync(Arg.Any<HttpContext>(), Arg.Any<string>(), Arg.Any<int>(), Arg.Any<IReadOnlyDictionary<string, string>>()).Returns(Task.CompletedTask);
        _logger = new();

        _middleware = new(
            _ =>
            {
                _nextCalled = true;
                return Task.CompletedTask;
            },
            new InviteTokenValidator(inviteOptions, Substitute.For<IInvitationTokenKeys>()),
            inviteOptions,
            authenticationOptions,
            Substitute.For<ITenantResolver>(),
            httpClientFactory,
            _errorPageProvider,
            _logger,
            new CanonicalIdentityResolver(authenticationOptions),
            _attestationIssuer,
            protector);
    }

    ClaimsPrincipal CreatePrincipal()
    {
        var claims = new List<Claim>
        {
            new(CanonicalIdentityClaims.ProviderKey, "workforce"),
            new(CanonicalIdentityClaims.Issuer, "https://identity.example.com"),
            new(CanonicalIdentityClaims.Subject, "provider-subject"),
            new("acr", "mfa"),
        };
        if (IncludeVerifiedEmailClaims)
        {
            claims.Add(new Claim("email", Email));
            claims.Add(new Claim("email_verified", bool.TrueString.ToLowerInvariant()));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
    }

    AuthenticationProperties CreateSessionProperties()
    {
        var properties = new AuthenticationProperties
        {
            IssuedUtc = new DateTimeOffset(2026, 8, 10, 1, 2, 3, TimeSpan.Zero),
        };
        properties.Items[InvitationAuthenticationState.TransactionStateKey] = Transaction;
        properties.Items[InvitationAuthenticationState.ChallengeStateKey] = SessionChallenge;
        properties.Items[InvitationAuthenticationState.CapabilityHashStateKey] = CapabilityHash;
        return properties;
    }

    protected static string ComputeHash(string token) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    protected sealed class RecordingAttestationIssuer : IInvitationAttestationIssuer
    {
        public InvitationVerifiedIdentity? Identity { get; private set; }

        public bool TryIssueStage(InvitationEntryState state, out string attestation)
        {
            attestation = "stage-attestation";
            return true;
        }

        public bool TryIssueComplete(InvitationEntryState state, InvitationVerifiedIdentity identity, out string attestation)
        {
            Identity = identity;
            attestation = "complete-attestation";
            return true;
        }
    }

    protected sealed class RecordingHandler : HttpMessageHandler
    {
        public HttpRequestMessage? Request { get; private set; }

        public string Body { get; private set; } = string.Empty;

        public HttpStatusCode StatusCode { get; set; } = HttpStatusCode.OK;

        /// <summary>Gets or sets the body the exchange endpoint answers with.</summary>
        public string ResponseBody { get; set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Request = request;
            Body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(StatusCode) { Content = new StringContent(ResponseBody) };
        }
    }
}
