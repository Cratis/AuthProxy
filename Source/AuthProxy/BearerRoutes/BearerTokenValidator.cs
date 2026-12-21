// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Buffers;
using System.Security.Claims;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.BearerRoutes.Dpop;
using Cratis.AuthProxy.Telemetry;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static Cratis.AuthProxy.Authentication.SingleClaimValue;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Validates the access token presented on a bearer route and builds the principal AuthProxy forwards for it.
/// </summary>
/// <param name="metadata">The source of the issuers' signing keys.</param>
/// <remarks>
/// The token is checked strictly: the issuer must be one the route accepts and must match exactly; the signature
/// must verify against a key the issuer publishes, with an asymmetric algorithm from
/// <see cref="BearerRouteDefaults.AllowedAlgorithms"/> (so neither <c language="text">none</c> nor a symmetric algorithm keyed
/// with a public key is accepted); the <c language="text">typ</c> header must name an access token; the audience must be one
/// the route accepts; and the token must carry an expiry and be within its lifetime, allowing only the route's small
/// clock skew. Encrypted tokens are refused. Only then are scopes and tenant looked at.
/// </remarks>
public sealed class BearerTokenValidator(IBearerIssuerMetadata metadata) : IBearerTokenValidator
{
    /// <summary>
    /// The longest tenant identifier accepted from a token.
    /// </summary>
    public const int MaximumTenantIdLength = Tenancy.TenantIdentifier.MaximumLength;

    /// <summary>
    /// The fixed refusal reason for access tokens carrying confirmation claims.
    /// </summary>
    internal const string SenderConstrainedTokenReason = "Sender-constrained access tokens are not supported.";

    const string ScopeClaimType = "scope";
    const string SubjectClaimType = "sub";

    static readonly SearchValues<char> _tokenCharacters = SearchValues.Create(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=");

    static readonly JsonWebTokenHandler _handler = new() { MapInboundClaims = false };

    enum TokenPresence
    {
        Absent = 0,
        Present = 1,
        Malformed = 2,
    }

    /// <summary>
    /// Gets the scopes a route requires, trimmed and without blanks.
    /// </summary>
    /// <param name="route">The route.</param>
    /// <returns>The required scopes.</returns>
    public static IEnumerable<string> RequiredScopes(ResolvedBearerRoute route) =>
        route.Route.RequiredScopes
            .Where(_ => !string.IsNullOrWhiteSpace(_))
            .Select(_ => _.Trim())
            .Distinct(StringComparer.Ordinal);

    /// <summary>
    /// Finds a bearer token in a request whose claimed issuer matches, without validating anything.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="matches">Decides whether a claimed issuer is one being looked for.</param>
    /// <param name="issuer">The first matching claimed issuer.</param>
    /// <returns><see langword="true"/> when some bearer token in the request names a matching issuer; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// This is the reading used to <em>refuse</em> a token, so it is deliberately more lenient than any scheme
    /// that might accept one: every <c language="text">Authorization</c> value is looked at, and every comma-separated
    /// part of each, since the JWT Bearer handler reads the values joined by commas; the scheme is matched
    /// case-insensitively and may be followed by any run of whitespace; and the token is trimmed. A header the
    /// strict reading of <see cref="Validate"/> would call malformed must not escape a refusal that a more
    /// forgiving handler downstream would then not make.
    /// <para>
    /// Only good for deciding which rules apply to a token, never for trusting it: nothing about the value has
    /// been checked.
    /// </para>
    /// </remarks>
    public static bool TryFindPresentedIssuer(HttpRequest request, Func<string, bool> matches, out string issuer)
    {
        issuer = string.Empty;
        var parts = request.Headers.Authorization
            .Where(value => !string.IsNullOrEmpty(value))
            .SelectMany(value => value!.Split(','));
        foreach (var part in parts)
        {
            if (TryReadMatchingIssuer(part, matches, out var candidate))
            {
                issuer = candidate;
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc/>
    public async Task<BearerTokenValidation> Validate(HttpRequest request, ResolvedBearerRoute route, CancellationToken cancellationToken)
    {
        using var activity = AuthProxyTelemetry.Start(WellKnownTelemetryNames.BearerValidateSpan);
        var validation = await ValidateToken(request, route, cancellationToken);
        AuthProxyTelemetry.BearerValidated(activity, validation.Status);
        return validation;
    }

    /// <summary>
    /// Reads the bearer token from a request with the same strict reading <see cref="Validate"/> applies.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="token">The token, only when one was read.</param>
    /// <returns><see langword="true"/> when the request carries exactly one well-formed bearer token; otherwise <see langword="false"/>.</returns>
    internal static bool TryReadStrictBearerToken(HttpRequest request, out string token) =>
        ReadBearerToken(request, out token) == TokenPresence.Present;

    /// <summary>
    /// Determines whether a claim declares an unsupported sender constraint.
    /// </summary>
    /// <param name="claim">The access-token claim.</param>
    /// <returns>Whether the claim is a confirmation claim, regardless of its value.</returns>
    internal static bool IsSenderConstrained(Claim claim) =>
        string.Equals(claim.Type, "cnf", StringComparison.OrdinalIgnoreCase);

    /// <summary>Validates signed JWT identity, scope, tenant and sender evidence before per-request enforcement.</summary>
    /// <param name="route">The selected route.</param>
    /// <param name="issuer">The verified issuer.</param>
    /// <param name="claims">The cryptographically verified claims.</param>
    /// <returns>The signed-token verdict.</returns>
    internal static BearerTokenValidation ValidateClaims(ResolvedBearerRoute route, ResolvedBearerIssuer issuer, Claim[] claims)
    {
        if (!DpopPresentation.TryConstraint(route, claims, out var senderConstraint))
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Invalid, SenderConstrainedTokenReason);
        }

        var scopes = claims
            .Where(_ => string.Equals(_.Type, ScopeClaimType, StringComparison.Ordinal))
            .SelectMany(_ => _.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var missingScopes = RequiredScopes(route).Where(_ => !scopes.Contains(_, StringComparer.Ordinal)).ToArray();
        if (missingScopes.Length > 0)
        {
            return BearerTokenValidation.Refused(
                BearerTokenValidationStatus.InsufficientScope,
                $"The token lacks the required scope(s) {string.Join(' ', missingScopes)}.") with { SenderConstraint = senderConstraint };
        }

        if (!TryGetSingleValue(claims, route.TenantClaimType, out var tenantId, trim: false) || !IsUsableTenantId(tenantId))
        {
            return BearerTokenValidation.Refused(
                BearerTokenValidationStatus.MissingTenant,
                $"The token carries no single usable '{route.TenantClaimType}' claim.");
        }

        string? environment = null;
        if (route.Route.EnvironmentClaimType.Length > 0
            && !TryGetSingleValue(claims, route.Route.EnvironmentClaimType, out environment, trim: false))
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.UnboundCredential, "The token carries no single usable environment constraint.");
        }

        var (identity, reason) = BuildIdentity(route, issuer, claims, scopes);
        if (identity is null)
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Invalid, reason);
        }

        return BearerTokenValidation.Success(new ClaimsPrincipal(identity), tenantId, environment) with
        {
            Issuer = issuer,
            SenderConstraint = senderConstraint,
            Resource = MatchedResource(route, claims),
            VerifiedClaims = claims,
        };
    }

    /// <summary>
    /// Validates the presented token; the traced body of <see cref="Validate"/>.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="route">The route.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The validation outcome.</returns>
    internal async Task<BearerTokenValidation> ValidateToken(HttpRequest request, ResolvedBearerRoute route, CancellationToken cancellationToken)
    {
        var header = ReadBearerToken(request, out var token);
        if (header == TokenPresence.Absent)
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Missing, "No bearer token was presented.");
        }

        if (header == TokenPresence.Malformed)
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Invalid, "The authorization header is malformed.");
        }

        if (!TryReadUnvalidatedIssuer(token, out var presentedIssuer))
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Invalid, "The token is not a signed JWT.");
        }

        var issuer = route.Issuers.FirstOrDefault(_ => string.Equals(_.Issuer, presentedIssuer, StringComparison.Ordinal));
        if (issuer is null)
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Invalid, "The token's issuer is not accepted on this route.");
        }

        return DpopPresentation.Check(request, route, await ValidateSignedToken(token, route, issuer, cancellationToken));
    }

    static string? MatchedResource(ResolvedBearerRoute route, Claim[] claims) =>
        route.Route.Audiences.Where(audience => !string.IsNullOrWhiteSpace(audience))
            .Select(audience => audience.Trim())
            .Intersect(claims.Where(claim => string.Equals(claim.Type, "aud", StringComparison.Ordinal)).Select(claim => claim.Value), StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .FirstOrDefault();

    static (ClaimsIdentity? Identity, string Reason) BuildIdentity(ResolvedBearerRoute route, ResolvedBearerIssuer issuer, Claim[] claims, string[] scopes)
    {
        const string reason = "The token carries no single subject.";
        if (!TryGetSingleValue(claims, SubjectClaimType, out var subject))
        {
            return (null, reason);
        }

        if (!TryBuildForwardedClaims(route, claims, out var forwarded, out var missingSource))
        {
            return (null, $"The token carries no '{missingSource}' claim for a configured claim mapping.");
        }

        if (!TryGetSingleValue(forwarded, SubjectClaimType, out _))
        {
            return (null, reason);
        }

        forwarded.Add(new Claim(BearerRouteClaims.Issuer, issuer.Issuer));
        forwarded.Add(new Claim(BearerRouteClaims.Subject, subject));
        if (TryGetSingleValue(claims, "azp", out var clientId) || TryGetSingleValue(claims, "client_id", out clientId))
        {
            forwarded.Add(new Claim(BearerRouteClaims.ClientId, clientId));
        }

        forwarded.AddRange(scopes.Select(_ => new Claim(BearerRouteClaims.Scope, _)));

        return (new ClaimsIdentity(forwarded, route.IdentityProvider, "name", ClaimTypes.Role), reason);
    }

    static TokenValidationParameters CreateParameters(ResolvedBearerRoute route, ResolvedBearerIssuer issuer, IReadOnlyCollection<SecurityKey> keys) => new()
    {
        ValidateIssuer = true,
        ValidIssuer = issuer.Issuer,
        ValidateAudience = true,
        RequireAudience = true,
        IgnoreTrailingSlashWhenValidatingAudience = false,
        ValidAudiences = route.Route.Audiences.Where(_ => !string.IsNullOrWhiteSpace(_)).Select(_ => _.Trim()).ToArray(),
        ValidateLifetime = true,
        RequireExpirationTime = true,
        ClockSkew = route.ClockSkew,
        RequireSignedTokens = true,
        ValidateIssuerSigningKey = true,
        IssuerSigningKeys = keys,
        ValidAlgorithms = BearerRouteDefaults.AllowedAlgorithms,
        ValidTypes = issuer.TokenTypes,
        SaveSigninToken = false,
    };

    static TokenPresence ReadBearerToken(HttpRequest request, out string token)
    {
        token = string.Empty;

        var values = request.Headers.Authorization;
        if (values.Count == 0)
        {
            return TokenPresence.Absent;
        }

        if (values.Count != 1 || values[0] is not { } value)
        {
            return TokenPresence.Malformed;
        }

        // Another scheme is not a bearer token at all, which RFC 6750 answers with a bare challenge.
        if (!DpopPresentation.IsTokenScheme(value, out var prefixLength))
        {
            return TokenPresence.Absent;
        }

        token = value[prefixLength..];
        return token.Length > 0 && token.AsSpan().IndexOfAnyExcept(_tokenCharacters) < 0
            ? TokenPresence.Present
            : TokenPresence.Malformed;
    }

    static bool TryReadMatchingIssuer(string part, Func<string, bool> matches, out string issuer)
    {
        issuer = string.Empty;
        if (!TryReadLenientBearerToken(part, out var token) || !TryReadUnvalidatedIssuer(token, out issuer))
        {
            return false;
        }

        return matches(issuer);
    }

    static bool TryReadLenientBearerToken(string value, out string token)
    {
        var scheme = DpopPresentation.LenientScheme(value);

        token = string.Empty;
        var trimmed = value.AsSpan().Trim();
        if (trimmed.Length <= scheme.Length)
        {
            return false;
        }

        if (!trimmed.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)
            || !char.IsWhiteSpace(trimmed[scheme.Length]))
        {
            return false;
        }

        token = trimmed[scheme.Length..].Trim().ToString();
        return token.Length > 0;
    }

    static bool TryReadUnvalidatedIssuer(string token, out string issuer)
    {
        issuer = string.Empty;
        if (!_handler.CanReadToken(token))
        {
            return false;
        }

        try
        {
            var jwt = _handler.ReadJsonWebToken(token);
            if (jwt.IsEncrypted || string.IsNullOrEmpty(jwt.Issuer))
            {
                return false;
            }

            issuer = jwt.Issuer;
            return true;
        }
        catch (Exception exception) when (exception is ArgumentException or SecurityTokenException or JsonException)
        {
            return false;
        }
    }

    static bool IsUsableTenantId(string tenantId) => Tenancy.TenantIdentifier.IsUsable(tenantId);

    static bool IsSingleValueIdentityClaim(string type) =>
        string.Equals(type, SubjectClaimType, StringComparison.OrdinalIgnoreCase)
        || string.Equals(type, "preferred_username", StringComparison.OrdinalIgnoreCase)
        || string.Equals(type, "name", StringComparison.OrdinalIgnoreCase);

    static bool TryBuildForwardedClaims(ResolvedBearerRoute route, Claim[] tokenClaims, out List<Claim> forwarded, out string missingSource)
    {
        missingSource = string.Empty;

        // AuthProxy's own namespaces are written by AuthProxy alone. A token that carries them does not get to
        // speak for the proxy: canonical identity claims would make the forwarded principal unbuildable, and
        // bearer-route claims would claim a client or scope the token was not validated for.
        // Role claims are dropped too: the issuer vouches for who the caller is and what the client may attempt,
        // and the forwarded principal carries no role the backend did not grant itself.
        forwarded = [.. tokenClaims
            .Where(_ => !CanonicalIdentityClaims.IsReserved(_.Type) && !BearerRouteClaims.IsReserved(_.Type) && !RoleClaims.Is(_.Type))
            .Select(_ => new Claim(_.Type, _.Value, _.ValueType))];

        foreach (var (target, source) in route.Route.ClaimMappings)
        {
            var values = tokenClaims
                .Where(_ => string.Equals(_.Type, source, StringComparison.Ordinal))
                .Select(_ => _.Value)
                .Where(_ => !string.IsNullOrWhiteSpace(_))
                .ToArray();
            if (HasUnusableMappingValues(target, values))
            {
                missingSource = source;
                return false;
            }

            // ClaimsPrincipal authorization lookups ignore case; no variant of an overwritten target may survive.
            forwarded.RemoveAll(_ => string.Equals(_.Type, target, StringComparison.OrdinalIgnoreCase));
            forwarded.AddRange(values.Select(_ => new Claim(target, _)));
        }

        return true;
    }

    static bool HasUnusableMappingValues(string target, string[] values)
    {
        if (values.Length == 0)
        {
            return true;
        }

        return IsSingleValueIdentityClaim(target) && values.Length != 1;
    }

    static bool HasAllowedAudienceCount(ResolvedBearerRoute route, TokenValidationResult validation)
    {
        if (!route.Route.RequireSingleAudience)
        {
            return true;
        }

        return validation.SecurityToken is JsonWebToken token && token.Audiences.Take(2).Count() == 1;
    }

    async Task<BearerTokenValidation> ValidateSignedToken(string token, ResolvedBearerRoute route, ResolvedBearerIssuer issuer, CancellationToken cancellationToken)
    {
        var keys = await metadata.GetSigningKeys(issuer, cancellationToken);
        if (keys is null)
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.IssuerUnavailable, "The issuer's signing keys are unavailable.");
        }

        var result = await _handler.ValidateTokenAsync(token, CreateParameters(route, issuer, keys));
        if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            // The token names a key this proxy has not seen — the issuer may have rotated. Ask for fresh keys once;
            // refreshes are rate limited, so this cannot be turned into a flood of requests to the issuer.
            keys = await metadata.GetSigningKeys(issuer, cancellationToken, refresh: true);
            if (keys is null)
            {
                return BearerTokenValidation.Refused(BearerTokenValidationStatus.IssuerUnavailable, "The issuer's signing keys are unavailable.");
            }

            result = await _handler.ValidateTokenAsync(token, CreateParameters(route, issuer, keys));
        }

        if (!result.IsValid || result.ClaimsIdentity is null)
        {
            return BearerTokenValidation.Refused(
                BearerTokenValidationStatus.Invalid,
                $"The token failed validation ({result.Exception?.GetType().Name ?? "unknown"}).");
        }

        if (!HasAllowedAudienceCount(route, result))
        {
            return BearerTokenValidation.Refused(BearerTokenValidationStatus.Invalid, "The token must name a single audience.");
        }

        return ValidateClaims(route, issuer, result.ClaimsIdentity.Claims.ToArray());
    }
}
