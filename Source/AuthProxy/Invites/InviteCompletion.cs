// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net.Http.Headers;
using System.Security.Claims;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.Telemetry;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using static Cratis.AuthProxy.Invites.InvitationClaimReader;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Invites;

/// <summary>
/// The one implementation of the invitation exchange, shared by the post-login middleware and the provider
/// callback so both complete an invitation identically — claims forwarding, recipient binding, tenant
/// matching and duplicate-subject handling included.
/// </summary>
/// <param name="tokenValidator">The validator for invite JWT tokens.</param>
/// <param name="config">The auth proxy configuration monitor.</param>
/// <param name="authConfig">The authentication configuration monitor.</param>
/// <param name="tenantResolver">The tenant resolver, consulted when the tenancy middleware has not run for the current request.</param>
/// <param name="httpClientFactory">The HTTP client factory used for the exchange call.</param>
/// <param name="logger">The logger.</param>
/// <param name="canonicalIdentityResolver">The shared canonical identity resolver, or <see langword="null"/> for legacy-compatible direct construction.</param>
/// <param name="attestationIssuer">The signed invitation-attestation issuer, or <see langword="null"/> for legacy-compatible direct construction.</param>
/// <param name="entryStateProtector">The protected invitation-entry state service, or <see langword="null"/> for legacy-compatible direct construction.</param>
class InviteCompletion(
    IInviteTokenValidator tokenValidator,
    IOptionsMonitor<C.AuthProxy> config,
    IOptionsMonitor<C.Authentication> authConfig,
    ITenantResolver tenantResolver,
    IHttpClientFactory httpClientFactory,
    ILogger logger,
    ICanonicalIdentityResolver? canonicalIdentityResolver,
    IInvitationAttestationIssuer? attestationIssuer,
    IInvitationEntryStateProtector? entryStateProtector) : IInviteCompletion
{
    /// <summary>
    /// The upper bound on an attested invitation capability's length, applied before any parsing of it.
    /// </summary>
    internal const int MaximumAttestedInvitationTokenLength = 4096;

    /// <inheritdoc/>
    public Task<InviteExchangeResult> ExchangeForRequest(HttpContext context, string inviteToken) =>
        AuthProxyTelemetry.TraceInviteExchange(async () => IsAttestedProtocolEnabled()
            ? await CompleteAttestedInvitation(
                context,
                inviteToken,
                async () =>
                {
                    // The evidence is the established cookie session, authenticated by name so the question
                    // asked is exactly "what session is this request running as".
                    var authentication = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    return new InvitationCompletionSession(
                        authentication.Succeeded,
                        authentication.Principal,
                        authentication.Properties,
                        authentication.Properties?.IssuedUtc);
                })
            : await ExchangeInvite(context, inviteToken, context.User, AuthenticationSchemeOf(context, context.User)));

    /// <inheritdoc/>
    public Task<InviteExchangeResult> ExchangeForTicket(HttpContext context, string inviteToken, ClaimsPrincipal principal, AuthenticationProperties properties) =>
        AuthProxyTelemetry.TraceInviteExchange(async () => IsAttestedProtocolEnabled()
            ? await CompleteAttestedInvitation(
                context,
                inviteToken,
                () => Task.FromResult(new InvitationCompletionSession(
                    Succeeded: true,
                    principal,
                    properties,

                    // The ticket was received this instant; no handler has stamped an issue instant yet.
                    properties.IssuedUtc ?? DateTimeOffset.UtcNow)))
            : await ExchangeInvite(context, inviteToken, principal, AuthenticationSchemeOf(context, principal, properties)));

    /// <inheritdoc/>
    public bool TryResolveLobbyRedirect(HttpContext context, string inviteToken, out string lobbyRedirectUrl)
    {
        lobbyRedirectUrl = string.Empty;
        var invite = config.CurrentValue.Invite;
        var tenantRelation = ResolveInvitationTenantRelation(inviteToken, context);
        var destination = tenantRelation == InvitationTenantRelation.Matching
            ? invite?.MatchingTenantInvitationDestination ?? C.InvitationCompletionDestination.ReturnUrl
            : C.InvitationCompletionDestination.Lobby;

        if (destination == C.InvitationCompletionDestination.ReturnUrl)
        {
            logger.InvitationCompletionDestinationSelected(destination, tenantRelation);
            return false;
        }

        var lobbyUrl = invite?.Lobby?.Frontend?.BaseUrl;
        if (string.IsNullOrWhiteSpace(lobbyUrl))
        {
            return false;
        }

        lobbyRedirectUrl = BuildLobbyRedirectUrlWithInvitationId(lobbyUrl, inviteToken);
        logger.InvitationCompletionDestinationSelected(destination, tenantRelation);
        return true;
    }

    /// <inheritdoc/>
    public bool TryResolveLandingDestination(string inviteToken, out string landingDestination)
    {
        landingDestination = string.Empty;
        var claim = config.CurrentValue.Invite?.LandingDestinationClaim;
        if (string.IsNullOrWhiteSpace(claim) || !TryGetSingleTokenClaim(inviteToken, claim, out var value))
        {
            return false;
        }

        if (!InvitationLandingDestination.IsAllowed(value))
        {
            logger.InvitationLandingDestinationRefused();
            return false;
        }

        landingDestination = value;
        return true;
    }

    /// <summary>
    /// Determines whether every tenant the request addresses matches the tenant the invitation names.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="tenantId">The tenant the invitation names.</param>
    /// <returns><see langword="true"/> when the request addresses no tenant or only the invitation's; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// Only a tenant named by where the request goes - its host, route or the deployment's fixed tenant - can contradict
    /// an invitation. The organization a signed-in person has selected, their own claims or a fallback default say
    /// who is asking, not where the invitation leads: a person who belongs to one organization must be able to accept
    /// an invitation to another, and in the attested exchange the invitation's tenant is the lobby's scope, which no
    /// selection ever names. Every resolution is evaluated on its own, as for an on-behalf session, so a resolution
    /// listed first cannot hide an address naming another tenant.
    /// </remarks>
    internal bool ResolvedTenantMatchesWhenPresent(HttpContext context, string tenantId) =>
        tenantResolver.ResolveEach(context)
            .Where(resolution => resolution.IsAddressedByRequest && IsPresent(resolution.TenantId))
            .All(resolution => FixedTimeEquals(tenantId, resolution.TenantId));

    static string? AuthenticationSchemeOf(HttpContext context, ClaimsPrincipal principal, AuthenticationProperties? properties = null) =>
        properties is not null && properties.Items.TryGetValue(Authentication.AuthenticationServiceCollectionExtensions.AuthenticationSchemeStateKey, out var scheme)
            ? scheme
            : context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Ticket?.AuthenticationScheme
                ?? principal.Identity?.AuthenticationType;

    /// <summary>Logs and maps a failed verified-identity resolution to its outward exchange outcome.</summary>
    /// <param name="logger">The logger to record the failure on.</param>
    /// <param name="identityResolution">The failed <see cref="VerifiedIdentityResolution"/>.</param>
    /// <returns>The <see cref="InviteExchangeResult"/> to answer the caller with.</returns>
    static InviteExchangeResult LogAndMapIdentityFailure(ILogger logger, VerifiedIdentityResolution identityResolution)
    {
        if (identityResolution.EmailOutcome == InviteExchangeResult.EmailMismatch)
        {
            logger.InviteEmailMismatch();
            return InviteExchangeResult.EmailMismatch;
        }

        if (identityResolution.EmailOutcome == InviteExchangeResult.EmailUnavailable)
        {
            logger.InviteEmailUnavailable();
            return InviteExchangeResult.EmailUnavailable;
        }

        logger.AttestedInvitationCompletionFailed(identityResolution.Reason);
        return InviteExchangeResult.Failed;
    }

    /// <summary>
    /// Resolves an email-targeted recipient's verified identity, enforcing the strict single-explicit-true
    /// email_verified claim requirement described on <see cref="ResolveVerifiedIdentity"/>.
    /// </summary>
    /// <param name="account">The authenticated principal with its single matching provider and canonical identity.</param>
    /// <param name="invitedEmail">The invited email captured with the entry state, before the session was awaited.</param>
    /// <param name="evidence">The session's assurance and authentication-time evidence.</param>
    /// <param name="requireVerifiedEmail">
    /// Whether the provider must also prove ownership of the invited address, captured with the entry state.
    /// </param>
    /// <returns>The resolved <see cref="VerifiedIdentityResolution"/>.</returns>
    /// <remarks>
    /// When <paramref name="requireVerifiedEmail"/> is <see langword="false"/> (the default), the invitation
    /// capability itself is the recipient authority: whoever presents it may complete it once, with whichever
    /// account they authenticate, and the attestation carries no email evidence. Otherwise every requirement
    /// here is unconditional: the recipient is the one captured at entry, the provider must
    /// supply exactly one well-formed address, and that address must be explicitly verified. Nothing is read
    /// from the configuration monitor at this point - the method is static so it cannot be - so a reload
    /// between the entry stage and here can neither widen the binding into an unbound invitation nor rename
    /// the claim a different recipient would be read from. The completion matches the captured recipient or
    /// fails closed.
    /// </remarks>
    static VerifiedIdentityResolution ResolveEmailTargetedIdentity(
        AuthenticatedProvider account,
        string invitedEmail,
        AssuranceEvidence evidence,
        bool requireVerifiedEmail)
    {
        var (principal, provider, canonical) = account;
        if (!provider.InvitationCompletionEnabled)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.EmailCompletionDisabledForProvider);
        }

        if (!InviteMiddleware.IsAnEmailAddress(invitedEmail))
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.RecipientModeInvalid);
        }

        if (!requireVerifiedEmail)
        {
            return VerifiedIdentityResolution.Success(new InvitationVerifiedIdentity(
                canonical.ProviderKey, canonical.NormalizedIssuer, canonical.Subject, null, evidence.Assurance, evidence.AuthenticatedAt));
        }

        if (!TryGetSingleExactClaim(principal, provider.EmailClaimType, out var email)
            || !InviteMiddleware.IsAnEmailAddress(email))
        {
            return VerifiedIdentityResolution.EmailUnavailable(invitedEmail);
        }

        if (!HasVerifiedMatchingEmail(principal, provider, invitedEmail, email))
        {
            return VerifiedIdentityResolution.EmailMismatch(invitedEmail, email);
        }

        return VerifiedIdentityResolution.Success(new InvitationVerifiedIdentity(
            canonical.ProviderKey, canonical.NormalizedIssuer, canonical.Subject, email, evidence.Assurance, evidence.AuthenticatedAt));
    }

    static bool HasVerifiedMatchingEmail(ClaimsPrincipal principal, C.CanonicalIdentity provider, string invitedEmail, string email)
    {
        if (!TryGetSingleExactClaim(principal, provider.EmailVerifiedClaimType, out var rawEmailVerified)
            || !bool.TryParse(rawEmailVerified, out var emailVerified))
        {
            return false;
        }

        return emailVerified && string.Equals(invitedEmail, email, StringComparison.OrdinalIgnoreCase);
    }

    static bool IsConfiguredButUnresolved(CanonicalIdentityResolution resolution) =>
        resolution.IsConfigured && (!resolution.Succeeded || resolution.Identity is null);

    static bool IsPresent(string? value) => !string.IsNullOrWhiteSpace(value);

    static bool TryReadTenantFromItems(HttpContext context, out string tenantId)
    {
        tenantId = string.Empty;
        if (!context.Items.TryGetValue(TenancyMiddleware.TenantIdItemKey, out var resolved)
            || !IsPresent(resolved as string))
        {
            return false;
        }

        tenantId = (string)resolved!;
        return true;
    }

    /// <summary>Calls the invitation exchange endpoint with a freshly issued attestation.</summary>
    /// <param name="context">The current <see cref="HttpContext"/>, consulted only for its cancellation token.</param>
    /// <param name="entryResolution">The succeeded <see cref="EntryStateResolution"/> naming the exchange URL and transaction.</param>
    /// <param name="attestation">The signed attestation bearer token.</param>
    /// <returns>The outcome of the exchange call.</returns>
    async Task<InviteExchangeResult> SendAttestedExchangeRequest(HttpContext context, EntryStateResolution entryResolution, string attestation)
    {
        using var client = httpClientFactory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, entryResolution.Invite.ExchangeUrl);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", attestation);
        request.Content = JsonContent.Create(new InvitationCompleteRequest(entryResolution.EntryState.InvitationTransaction));

        try
        {
            using var response = await client.SendAsync(request, context.RequestAborted);
            if (response.StatusCode == System.Net.HttpStatusCode.Conflict)
            {
                logger.InviteSubjectAlreadyExists();
                return InviteExchangeResult.DuplicateSubject;
            }

            if (!response.IsSuccessStatusCode)
            {
                logger.InviteExchangeEndpointFailed((int)response.StatusCode);
                return InviteExchangeResult.Failed;
            }

            logger.InviteExchangedSuccessfully();
            return InviteExchangeResult.Success;
        }
        catch (Exception exception)
        {
            logger.FailedToCallInviteExchangeEndpoint(exception, entryResolution.Invite.ExchangeUrl);
            return InviteExchangeResult.Failed;
        }
    }

    async Task<InviteExchangeResult> CompleteAttestedInvitation(HttpContext context, string inviteToken, Func<Task<InvitationCompletionSession>> sessionFactory)
    {
        InvitationPageEmails.Clear(context);
        var entryResolution = ResolveEntryState(context, inviteToken);
        if (!entryResolution.Succeeded)
        {
            logger.AttestedInvitationCompletionFailed(entryResolution.Reason);
            return InviteExchangeResult.Failed;
        }

        var session = await sessionFactory();
        if (!session.Succeeded)
        {
            logger.AttestedInvitationCompletionFailed(InvitationCompletionFailureReason.SessionNotEstablished);
            return InviteExchangeResult.Failed;
        }

        if (!InvitationAuthenticationState.Matches(entryResolution.EntryState, session.Properties))
        {
            logger.AttestedInvitationCompletionFailed(InvitationCompletionFailureReason.ChallengeBindingMismatch);
            return InviteExchangeResult.Failed;
        }

        var identityResolution = ResolveVerifiedIdentity(session, entryResolution);
        if (!identityResolution.Succeeded)
        {
            if (identityResolution.Emails is { } emails)
            {
                InvitationPageEmails.Remember(context, emails);
            }
            return LogAndMapIdentityFailure(logger, identityResolution);
        }

        if (!attestationIssuer!.TryIssueComplete(entryResolution.EntryState, identityResolution.Identity, out var attestation))
        {
            logger.AttestedInvitationCompletionFailed(InvitationCompletionFailureReason.AttestationIssuanceFailed);
            return InviteExchangeResult.Failed;
        }

        return await SendAttestedExchangeRequest(context, entryResolution, attestation);
    }

    /// <summary>
    /// Same guard order as the original compound condition; split into named stages only so each one can
    /// report its own bounded reason instead of a single collapsed boolean.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="inviteToken">The invitation capability presented on the request.</param>
    /// <returns>The resolved <see cref="EntryStateResolution"/>.</returns>
    EntryStateResolution ResolveEntryState(HttpContext context, string inviteToken)
    {
        var invite = config.CurrentValue.Invite;
        if (invite is null)
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.ProtocolMisconfigured);
        }

        if (!IsAttestedProtocolWired())
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.ProtocolMisconfigured);
        }

        if (inviteToken.Length > MaximumAttestedInvitationTokenLength)
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.CapabilityTokenTooLong);
        }

        if (!TryUnprotectEntryState(context, out var entryState))
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.EntryStateUnprotectFailed);
        }

        var capabilityFailure = InvitationEntryChecks.ValidateEntryCapability(entryState, inviteToken);
        if (capabilityFailure != InvitationCompletionFailureReason.None)
        {
            return EntryStateResolution.Failure(capabilityFailure);
        }

        return ResolveTenantScopedEntryState(context, invite, entryState, inviteToken);
    }

    /// <summary>
    /// Continues the entry-state guard chain once capability and invitation-id evidence have checked out,
    /// resolving the tenant-scoped facts and the recipient mode.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="invite">The resolved invite configuration.</param>
    /// <param name="entryState">The unprotected invitation-entry state.</param>
    /// <param name="inviteToken">The invitation capability presented on the request.</param>
    /// <returns>The resolved <see cref="EntryStateResolution"/>.</returns>
    EntryStateResolution ResolveTenantScopedEntryState(HttpContext context, C.Invite invite, InvitationEntryState entryState, string inviteToken)
    {
        if (string.IsNullOrWhiteSpace(invite.TenantClaim))
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.TenantClaimNotConfigured);
        }

        if (!TryGetSingleTokenClaim(inviteToken, invite.TenantClaim, out var tenantId))
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.TenantClaimInvalid);
        }

        if (!FixedTimeEquals(entryState.TenantId, tenantId))
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.TenantIdMismatch);
        }

        if (!InvitationEntryChecks.TryResolveRecipient(inviteToken, invite, out var recipient))
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.RecipientModeInvalid);
        }

        if (!ResolvedTenantMatchesWhenPresent(context, tenantId))
        {
            return EntryStateResolution.Failure(InvitationCompletionFailureReason.RequestTenantMismatch);
        }

        return EntryStateResolution.Success(new AttestedEntry(invite, entryState, recipient));
    }

    bool IsAttestedProtocolWired() =>
        canonicalIdentityResolver is not null && attestationIssuer is not null && entryStateProtector is not null;

    bool TryUnprotectEntryState(HttpContext context, out InvitationEntryState entryState)
    {
        entryState = default!;
        return context.Request.Cookies.TryGetValue(Cookies.InvitationEntryState, out var protectedState)
            && entryStateProtector!.TryUnprotect(protectedState, out entryState);
    }

    /// <summary>
    /// Resolves the verified identity an attested completion may be issued for, against the recipient facts
    /// captured by <see cref="ResolveEntryState"/> before the session was awaited.
    /// </summary>
    /// <param name="session">The completion session carrying the authenticated principal.</param>
    /// <param name="entryResolution">The succeeded entry-state resolution carrying the captured recipient facts.</param>
    /// <returns>The resolved <see cref="VerifiedIdentityResolution"/>.</returns>
    /// <remarks>
    /// Unlike the legacy protocol's <see cref="EvaluateInvitedEmailBinding"/> call below, a missing/duplicated/
    /// unparseable email_verified claim is never treated as acceptable here - only a single claim parsing to
    /// exactly true counts as verified; anything else is evaluated as unverified, exactly like an explicit "false".
    /// </remarks>
    VerifiedIdentityResolution ResolveVerifiedIdentity(InvitationCompletionSession session, EntryStateResolution entryResolution)
    {
        var principal = session.Principal;
        if (principal is null)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.PrincipalMissing);
        }

        // The scheme is asserted, never read off the principal: by this point in both call sites - a
        // re-authenticated cookie session, or a ticket about to be signed into that same cookie scheme -
        // the principal is already the once-canonicalized cookie identity, not a fresh provider callback.
        // A protocol-dependent artifact like ClaimsIdentity.AuthenticationType (OIDC's default identity
        // carries "AuthenticationTypes.Federation", never the provider's scheme name or "Cookies") must
        // never stand in for that server-owned fact, upstream Cratis/AuthProxy#122.
        var resolution = canonicalIdentityResolver!.Resolve(principal, CookieAuthenticationDefaults.AuthenticationScheme);
        if (!resolution.IsConfigured)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.CanonicalIdentityNotConfigured);
        }

        if (!resolution.Succeeded || resolution.Identity is null)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.CanonicalIdentityResolutionFailed);
        }

        return ResolveVerifiedIdentityForCanonical(principal, session, entryResolution, resolution.Identity);
    }

    /// <summary>
    /// Continues verified-identity resolution once the canonical identity itself has resolved: locates the
    /// single configured provider matching its provider key, then resolves the recipient-mode-specific facts.
    /// </summary>
    /// <param name="principal">The authenticated principal.</param>
    /// <param name="session">The completion session carrying the authentication-time evidence.</param>
    /// <param name="entryResolution">The succeeded entry-state resolution carrying the captured recipient facts.</param>
    /// <param name="canonical">The resolved canonical federated identity.</param>
    /// <returns>The resolved <see cref="VerifiedIdentityResolution"/>.</returns>
    VerifiedIdentityResolution ResolveVerifiedIdentityForCanonical(
        ClaimsPrincipal principal, InvitationCompletionSession session, EntryStateResolution entryResolution, CanonicalFederatedIdentity canonical)
    {
        var providers = ResolveCanonicalProviders(canonical);
        if (providers.Length != 1)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.ProviderConfigurationAmbiguous);
        }

        var provider = providers[0];
        if (!TryGetSingleExactClaim(principal, provider.AssuranceClaimType, out var assurance)
            || session.AuthenticatedAt is not { } authenticatedAt)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.AssuranceEvidenceUnavailable);
        }

        if (string.IsNullOrEmpty(entryResolution.RecipientProviderKey))
        {
            return ResolveEmailTargetedIdentity(
                new AuthenticatedProvider(principal, provider, canonical),
                entryResolution.InvitedEmail,
                new AssuranceEvidence(assurance, authenticatedAt),
                entryResolution.Invite.RequireVerifiedEmail);
        }

        if (!provider.InvitationIdentityBindingCompletionEnabled)
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.IdentityBindingCompletionDisabled);
        }

        if (!FixedTimeEquals(canonical.ProviderKey, entryResolution.RecipientProviderKey))
        {
            return VerifiedIdentityResolution.Failure(InvitationCompletionFailureReason.IdentityBindingProviderMismatch);
        }

        return VerifiedIdentityResolution.Success(new InvitationVerifiedIdentity(
            canonical.ProviderKey, canonical.NormalizedIssuer, canonical.Subject, null, assurance, authenticatedAt));
    }

    C.CanonicalIdentity[] ResolveCanonicalProviders(CanonicalFederatedIdentity canonical)
    {
        // One snapshot answers both provider questions: two reads of the monitor could disagree and admit a
        // provider that never appeared in a single configuration state.
        var authentication = authConfig.CurrentValue;
        return authentication.OidcProviders
            .Where(_ => string.Equals(_.CanonicalIdentity?.ProviderKey, canonical.ProviderKey, StringComparison.Ordinal))
            .Select(_ => _.CanonicalIdentity!)
            .Concat(authentication.OAuthProviders
                .Where(_ => string.Equals(_.CanonicalIdentity?.ProviderKey, canonical.ProviderKey, StringComparison.Ordinal))
                .Select(_ => _.CanonicalIdentity!))
            .ToArray();
    }

    async Task<InviteExchangeResult> ExchangeInvite(HttpContext context, string inviteToken, ClaimsPrincipal principal, string? authenticationScheme)
    {
        InvitationPageEmails.Clear(context);
        var exchangeUrl = config.CurrentValue.Invite?.ExchangeUrl;
        if (string.IsNullOrWhiteSpace(exchangeUrl))
        {
            logger.InviteExchangeUrlNotConfigured();
            return InviteExchangeResult.Failed;
        }

        var canonicalResolution = canonicalIdentityResolver?.Resolve(principal, authenticationScheme)
            ?? CanonicalIdentityResolution.SanitizedLegacy(principal);
        if (IsConfiguredButUnresolved(canonicalResolution))
        {
            return InviteExchangeResult.Failed;
        }

        var subject = ResolveSubject(principal, canonicalResolution.Identity);
        var identityProvider = ResolveIdentityProvider(principal, canonicalResolution.Identity);

        var authenticatedEmail = ResolveAuthenticatedEmail(principal);

        // An invitation is a bearer link: anyone with the URL could sign in with their own account and be
        // provisioned as the invited user, and the link stops working once it has been used. A deployment may
        // opt into binding the invite to its intended recipient (Invite.RequireVerifiedEmail), which requires
        // provider-supplied authenticated-session email evidence to match the invited email.
        var binding = EvaluateInvitedEmailBinding(context, principal, inviteToken, authenticatedEmail);
        if (binding == InviteExchangeResult.EmailUnavailable)
        {
            logger.InviteEmailUnavailable();
            return binding;
        }

        if (binding == InviteExchangeResult.EmailMismatch)
        {
            logger.InviteEmailMismatch();
            return binding;
        }

        using var client = httpClientFactory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, exchangeUrl);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", inviteToken);

        // Forward the provider-supplied authenticated-session email evidence and any email_verified value so the
        // backend can perform its own defense-in-depth check at accept time. The value can be true, false, or null;
        // OAuth providers may not supply an independent email verification claim.
        request.Content = canonicalResolution.Identity is { } canonicalIdentity
            ? JsonContent.Create(new
            {
                subject,
                providerKey = canonicalIdentity.ProviderKey,
                issuer = canonicalIdentity.NormalizedIssuer,
                identityProvider,
                email = authenticatedEmail.Address,
                emailVerified = authenticatedEmail.Verified
            })
            : JsonContent.Create(new { subject, identityProvider, email = authenticatedEmail.Address, emailVerified = authenticatedEmail.Verified });

        return await SendLegacyExchangeRequest(client, request, exchangeUrl);
    }

    async Task<InviteExchangeResult> SendLegacyExchangeRequest(HttpClient client, HttpRequestMessage request, string exchangeUrl)
    {
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request);
        }
        catch (Exception ex)
        {
            logger.FailedToCallInviteExchangeEndpoint(ex, exchangeUrl);
            return InviteExchangeResult.Failed;
        }

        if (response.StatusCode == System.Net.HttpStatusCode.Conflict)
        {
            logger.InviteSubjectAlreadyExists();
            return InviteExchangeResult.DuplicateSubject;
        }

        if (!response.IsSuccessStatusCode)
        {
            logger.InviteExchangeEndpointFailed((int)response.StatusCode);
            return InviteExchangeResult.Failed;
        }

        logger.InviteExchangedSuccessfully();
        return InviteExchangeResult.Success;
    }

    /// <summary>
    /// Evaluates the invite against the authenticated account, enforcing that the invited email (when the
    /// token carries one) matches provider-supplied authenticated-session email evidence.
    /// </summary>
    /// <param name="context">The request that may display the binding failure.</param>
    /// <param name="principal">The provider principal, used only to capture display evidence.</param>
    /// <param name="inviteToken">The validated invite token.</param>
    /// <param name="authenticated">
    /// The authenticating account's email and the provider's <c language="text">email_verified</c> value:
    /// <see langword="true"/>, <see langword="false"/>, or <see langword="null"/> when the provider supplies no
    /// independent verification claim.
    /// </param>
    /// <returns>
    /// <see cref="InviteExchangeResult.Success"/> when the invite is not bound to a specific email or the
    /// authenticated email matches it; <see cref="InviteExchangeResult.EmailUnavailable"/> when the provider
    /// supplied no address to bind against; otherwise <see cref="InviteExchangeResult.EmailMismatch"/>.
    /// </returns>
    /// <remarks>
    /// The two failures are kept apart deliberately. A provider that cannot tell us who this is and a provider
    /// that told us it is somebody else are different facts, and collapsing them reports a specific, wrong cause
    /// to an invitee whose account and address are both correct — leaving them no action that could work.
    /// </remarks>
    InviteExchangeResult EvaluateInvitedEmailBinding(HttpContext context, ClaimsPrincipal principal, string inviteToken, AuthenticatedEmail authenticated)
    {
        if (config.CurrentValue.Invite?.RequireVerifiedEmail != true)
        {
            // Strict recipient binding is opt-in: the capability alone authorizes its one completion.
            return InviteExchangeResult.Success;
        }

        if (!TryGetInvitedEmail(inviteToken, out var invitedEmail))
        {
            // The invite does not target a specific email - there is nothing to bind against.
            return InviteExchangeResult.Success;
        }

        if (string.IsNullOrWhiteSpace(authenticated.Address))
        {
            InvitationPageEmails.Remember(context, new(invitedEmail, string.Empty));
            return InviteExchangeResult.EmailUnavailable;
        }

        // The invite is bound to a specific email, so the account must own that email and the provider
        // must not have flagged it as unverified.
        if (authenticated.IsUnverifiedOrDifferentFrom(invitedEmail))
        {
            InvitationPageEmails.Remember(context, new(invitedEmail, InvitationPageEmails.AssertedAddress(principal)));
            return InviteExchangeResult.EmailMismatch;
        }

        return InviteExchangeResult.Success;
    }

    bool TryGetInvitedEmail(string inviteToken, out string invitedEmail)
    {
        invitedEmail = string.Empty;
        var emailClaim = config.CurrentValue.Invite?.EmailClaim;
        return !string.IsNullOrWhiteSpace(emailClaim)
            && tokenValidator.TryGetClaim(inviteToken, emailClaim, out invitedEmail)
            && !string.IsNullOrWhiteSpace(invitedEmail);
    }

    /// <summary>
    /// Resolves the observed relation between the invitation's configured tenant claim and the tenant resolved
    /// for the request.
    /// </summary>
    /// <param name="inviteToken">The validated invitation capability.</param>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <returns>The observed tenant relation.</returns>
    /// <remarks>
    /// Equality is observational routing evidence, not issuer identity. Any issuer holding the signing key can
    /// write the tenant claim. A match proves only that the invitation names the tenant serving the request.
    /// </remarks>
    InvitationTenantRelation ResolveInvitationTenantRelation(string inviteToken, HttpContext context)
    {
        if (!TryGetTokenTenant(inviteToken, out var tokenTenantId)
            || !TryResolveTenant(context, out var resolvedTenantId))
        {
            return InvitationTenantRelation.Unresolved;
        }

        return string.Equals(tokenTenantId, resolvedTenantId, StringComparison.OrdinalIgnoreCase)
            ? InvitationTenantRelation.Matching
            : InvitationTenantRelation.NonMatching;
    }

    /// <summary>
    /// Resolves the tenant the current request is being served for.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="tenantId">The resolved tenant when one exists.</param>
    /// <returns><see langword="true"/> when a tenant resolves for the request; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// On the middleware path <see cref="TenancyMiddleware"/> has already resolved the tenant into
    /// <see cref="HttpContext.Items"/>. The provider callback is answered inside authentication, before that
    /// middleware runs, so the same resolver is consulted directly there — it reads the same request facts
    /// the follow-up request would have presented, so both paths answer the tenant question identically.
    /// </remarks>
    bool TryResolveTenant(HttpContext context, out string tenantId) =>
        TryReadTenantFromItems(context, out tenantId) || TryResolveTenantDirectly(context, out tenantId);

    /// <summary>
    /// Consults the resolver directly. An Items entry that is present but blank must not fall back to the resolver.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="tenantId">The resolved tenant when one exists.</param>
    /// <returns><see langword="true"/> when the resolver yields a tenant; otherwise <see langword="false"/>.</returns>
    bool TryResolveTenantDirectly(HttpContext context, out string tenantId)
    {
        tenantId = string.Empty;
        if (context.Items.ContainsKey(TenancyMiddleware.TenantIdItemKey))
        {
            return false;
        }

        if (!tenantResolver.TryResolve(context, out string directlyResolved) || !IsPresent(directlyResolved))
        {
            return false;
        }

        tenantId = directlyResolved;
        return true;
    }

    bool TryGetTokenTenant(string inviteToken, out string tokenTenantId)
    {
        tokenTenantId = string.Empty;
        var tenantClaim = config.CurrentValue.Invite?.TenantClaim;
        return !string.IsNullOrEmpty(tenantClaim)
            && tokenValidator.TryGetClaim(inviteToken, tenantClaim, out tokenTenantId)
            && !string.IsNullOrWhiteSpace(tokenTenantId);
    }

    string BuildLobbyRedirectUrlWithInvitationId(string lobbyUrl, string inviteToken)
    {
        var inviteConfig = config.CurrentValue.Invite;
        if (inviteConfig?.AppendInvitationIdToQueryString != true)
        {
            return lobbyUrl;
        }

        var queryKey = string.IsNullOrWhiteSpace(inviteConfig.InvitationIdQueryStringKey)
            ? "invitationId"
            : inviteConfig.InvitationIdQueryStringKey;

        if (!tokenValidator.TryGetClaim(inviteToken, "jti", out var invitationId)
            || string.IsNullOrWhiteSpace(invitationId))
        {
            return lobbyUrl;
        }

        var separator = lobbyUrl.Contains('?') ? '&' : '?';
        return $"{lobbyUrl}{separator}{Uri.EscapeDataString(queryKey)}={Uri.EscapeDataString(invitationId)}";
    }

    bool IsAttestedProtocolEnabled() => config.CurrentValue.Invite?.Attestation is not null;

    /// <summary>An attested invitation's pre-HTTP entry-state resolution.</summary>
    /// <param name="Reason">The bounded failure reason, or <see cref="InvitationCompletionFailureReason.None"/> on success.</param>
    /// <param name="Entry">The resolved entry facts; default on failure.</param>
    /// <remarks>
    /// The recipient facts are captured here, from one configuration snapshot, and carried through the rest of
    /// the request. The stages after this one await the session, and the options monitor can publish a new
    /// configuration while that await is outstanding.
    /// </remarks>
    readonly record struct EntryStateResolution(InvitationCompletionFailureReason Reason, AttestedEntry Entry)
    {
        public bool Succeeded => Reason == InvitationCompletionFailureReason.None;

        public C.Invite Invite => Entry.Invite;

        public InvitationEntryState EntryState => Entry.EntryState;

        public string RecipientProviderKey => Entry.Recipient.ProviderKey;

        public string InvitedEmail => Entry.Recipient.InvitedEmail;

        public static EntryStateResolution Success(AttestedEntry entry) =>
            new(InvitationCompletionFailureReason.None, entry);

        public static EntryStateResolution Failure(InvitationCompletionFailureReason reason) =>
            new(reason, new AttestedEntry(default!, default!, new InvitationRecipient(string.Empty, string.Empty)));
    }

    /// <summary>The facts an attested invitation's entry state resolved to.</summary>
    /// <param name="Invite">The resolved invite configuration.</param>
    /// <param name="EntryState">The unprotected invitation-entry state.</param>
    /// <param name="Recipient">The recipient the invitation is bound to.</param>
    readonly record struct AttestedEntry(C.Invite Invite, InvitationEntryState EntryState, InvitationRecipient Recipient);

    /// <summary>The authenticated principal with the single configured provider and canonical identity it resolved to.</summary>
    /// <param name="Principal">The authenticated principal.</param>
    /// <param name="Provider">The single configured canonical identity provider matching the resolved provider key.</param>
    /// <param name="Canonical">The resolved canonical federated identity.</param>
    readonly record struct AuthenticatedProvider(ClaimsPrincipal Principal, C.CanonicalIdentity Provider, CanonicalFederatedIdentity Canonical);

    /// <summary>The session's authentication assurance evidence.</summary>
    /// <param name="Assurance">The provider-supplied authentication assurance evidence.</param>
    /// <param name="AuthenticatedAt">The session's authentication-time evidence.</param>
    readonly record struct AssuranceEvidence(string Assurance, DateTimeOffset AuthenticatedAt);

    /// <summary>
    /// An attested invitation's verified-identity resolution. A failure carries either a bounded reason, or
    /// - for the email-targeted recipient mode - the specific <see cref="InviteExchangeResult.EmailMismatch"/>/
    /// <see cref="InviteExchangeResult.EmailUnavailable"/> outcome.
    /// </summary>
    /// <param name="Identity">The resolved verified identity.</param>
    /// <param name="EmailOutcome">The specific email-binding outcome for the email-targeted recipient mode.</param>
    /// <param name="Reason">The bounded failure reason, or <see cref="InvitationCompletionFailureReason.None"/> on success.</param>
    /// <param name="Emails">Display-only email evidence for an email-binding failure.</param>
    readonly record struct VerifiedIdentityResolution(InvitationVerifiedIdentity Identity, InviteExchangeResult EmailOutcome, InvitationCompletionFailureReason Reason, InvitationPageEmails? Emails = null)
    {
        public bool Succeeded => EmailOutcome == InviteExchangeResult.Success;

        public static VerifiedIdentityResolution EmailUnavailable(string invitedEmail) =>
            new(Identity: default!, EmailOutcome: InviteExchangeResult.EmailUnavailable, Reason: InvitationCompletionFailureReason.None, Emails: new(invitedEmail, string.Empty));

        public static VerifiedIdentityResolution EmailMismatch(string invitedEmail, string assertedEmail) =>
            new(Identity: default!, EmailOutcome: InviteExchangeResult.EmailMismatch, Reason: InvitationCompletionFailureReason.None, Emails: new(invitedEmail, assertedEmail));

        public static VerifiedIdentityResolution Success(InvitationVerifiedIdentity identity) =>
            new(Identity: identity, EmailOutcome: InviteExchangeResult.Success, Reason: InvitationCompletionFailureReason.None);

        public static VerifiedIdentityResolution Failure(InvitationCompletionFailureReason reason) =>
            new(Identity: default!, EmailOutcome: InviteExchangeResult.Failed, Reason: reason);
    }
}
