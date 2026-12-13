// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Globalization;
using System.Security.Claims;
using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Extension methods for building a <see cref="ClientPrincipal"/> from an
/// <see cref="HttpContext"/> and for setting the Microsoft Identity headers.
/// </summary>
public static class ClientPrincipalExtensions
{
    /// <summary>The forwarded claim carrying the session's authentication time, in Unix seconds.</summary>
    internal const string AuthenticationTimeClaim = "auth_time";

    /// <summary>
    /// Builds the <see cref="ClientPrincipal"/> the request acts as: the represented user while an on-behalf session
    /// is active on it, otherwise the authenticated caller (see <see cref="BuildActorClientPrincipal"/>).
    /// Returns <see langword="null"/> when the user is not authenticated.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/> to read the claims from.</param>
    /// <returns>
    /// A populated <see cref="ClientPrincipal"/> when the user is authenticated;
    /// <see langword="null"/> otherwise.
    /// </returns>
    /// <remarks>
    /// Everything that identifies the caller to an application — the forwarded headers, the identity endpoint call,
    /// the identity details cookie — reads this, so an active on-behalf session changes all of them at once and none
    /// of them can be left presenting the actor as the user.
    /// </remarks>
    public static ClientPrincipal? BuildClientPrincipal(this HttpContext context) =>
        context.TryGetOnBehalf(out var onBehalf) ? onBehalf.Represented : context.BuildActorClientPrincipal();

    /// <summary>
    /// Builds a <see cref="ClientPrincipal"/> from the authenticated <see cref="ClaimsPrincipal"/> on the given
    /// <paramref name="context"/> — the caller's own identity, whether or not they act on behalf of somebody else.
    /// Returns <see langword="null"/> when the user is not authenticated.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/> to read the claims from.</param>
    /// <returns>
    /// A populated <see cref="ClientPrincipal"/> when the user is authenticated;
    /// <see langword="null"/> otherwise.
    /// </returns>
    public static ClientPrincipal? BuildActorClientPrincipal(this HttpContext context)
    {
        var user = context.User;
        if (user.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        // Resolve against the scheme that actually authenticated this request — the framework records it in
        // the authenticate-result feature. The identity's AuthenticationType is NOT that scheme: an OIDC
        // token-validated identity carries "AuthenticationTypes.Federation", which no provider is registered
        // under, so resolving with it made every canonical OIDC session fail closed here — and the request
        // was then proxied without identity headers while the cookie session itself stayed perfectly valid.
        var authenticationScheme = context.Features.Get<IAuthenticateResultFeature>()?
                .AuthenticateResult?.Ticket?.AuthenticationScheme
            ?? user.Identity.AuthenticationType;

        return context.BuildClientPrincipal(
            user,
            authenticationScheme,
            context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Properties);
    }

    /// <summary>
    /// Builds the client principal for an authenticated <paramref name="user"/> that is not necessarily the one on the request.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="user">The authenticated user to describe.</param>
    /// <param name="authenticationScheme">The scheme the user's identity is resolved against.</param>
    /// <param name="properties">The authentication properties of the session the user belongs to, when there are any.</param>
    /// <returns>The <see cref="ClientPrincipal"/>, or <see langword="null"/> when the user is not authenticated or the identity does not resolve.</returns>
    /// <remarks>
    /// Used where the principal is known before it is on the request, such as the provider callback that is about to
    /// establish the session.
    /// </remarks>
    public static ClientPrincipal? BuildClientPrincipal(
        this HttpContext context,
        ClaimsPrincipal user,
        string? authenticationScheme,
        AuthenticationProperties? properties)
    {
        if (user.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        // Only a browser session records the authentication time AuthProxy observed; read it before the principal is
        // replaced by a canonical one, which carries no session metadata.
        var authenticationTime = ResolveAuthenticationTime(user, properties, authenticationScheme);

        var canonicalResolution = ResolveCanonicalIdentity(context, user, authenticationScheme);
        if (canonicalResolution?.IsConfigured == true)
        {
            if (!HasCanonicalIdentityAndPrincipal(canonicalResolution))
            {
                return null;
            }

            user = canonicalResolution.Principal!;
        }

        var isCanonical = canonicalResolution?.IsConfigured == true && canonicalResolution.Succeeded;

        return new ClientPrincipal
        {
            IdentityProvider = canonicalResolution?.Identity?.ProviderKey ?? user.Identity!.AuthenticationType ?? "unknown",
            UserId = ResolveUserId(user, canonicalResolution?.Identity),
            UserDetails = ResolveUserDetails(user),
            UserRoles = ResolveRoles(user, isCanonical),
            Claims = ResolveForwardedClaims(user, isCanonical, authenticationTime),
            AccountProvider = GetAccountProvider(user, properties, authenticationScheme, isCanonical),
        };
    }

    /// <summary>
    /// Adds the Microsoft Identity Platform headers to an
    /// <see cref="HttpRequest"/> from the given <paramref name="principal"/>.
    /// </summary>
    /// <param name="request">The <see cref="HttpRequest"/> to enrich with identity headers.</param>
    /// <param name="principal">The <see cref="ClientPrincipal"/> whose identity to forward.</param>
    /// <remarks>
    /// Every value goes through <see cref="HeaderValue.ToTransportValue"/>, so a name a header field cannot
    /// carry is sent as an RFC 8187 <c language="text">ext-value</c> and announced by the
    /// <see cref="Headers.PrincipalNameExtended"/> sibling. An already-safe name is untouched and no
    /// sibling is written — see <see cref="HeaderValue"/> for why the encoding is conditional.
    /// </remarks>
    public static void SetMicrosoftIdentityHeaders(this HttpRequest request, ClientPrincipal principal)
    {
        var userDetails = HeaderValue.ToTransportValue(principal.UserDetails);

        request.Headers[Headers.Principal] = principal.ToBase64();
        request.Headers[Headers.PrincipalId] = HeaderValue.ToTransportValue(principal.UserId);
        request.Headers[Headers.PrincipalName] = userDetails;
        request.Headers.Remove(Headers.PrincipalNameExtended);

        if (HeaderValue.RequiresExtendedValue(principal.UserDetails))
        {
            request.Headers[Headers.PrincipalNameExtended] = userDetails;
        }
    }

    /// <summary>
    /// Adds the Microsoft Identity Platform headers to an
    /// <see cref="HttpRequestMessage"/> from the given <paramref name="principal"/>.
    /// </summary>
    /// <param name="requestMessage">The outgoing HTTP request message to enrich.</param>
    /// <param name="principal">The <see cref="ClientPrincipal"/> whose identity to forward.</param>
    /// <inheritdoc cref="SetMicrosoftIdentityHeaders(HttpRequest, ClientPrincipal)" path="/remarks"/>
    public static void SetMicrosoftIdentityHeaders(this HttpRequestMessage requestMessage, ClientPrincipal principal)
    {
        requestMessage.Headers.Remove(Headers.Principal);
        requestMessage.Headers.Remove(Headers.PrincipalId);
        requestMessage.Headers.Remove(Headers.PrincipalName);
        requestMessage.Headers.Remove(Headers.PrincipalNameExtended);

        var userDetails = HeaderValue.ToTransportValue(principal.UserDetails);

        requestMessage.Headers.Add(Headers.Principal, principal.ToBase64());
        requestMessage.Headers.Add(Headers.PrincipalId, HeaderValue.ToTransportValue(principal.UserId));
        requestMessage.Headers.Add(Headers.PrincipalName, userDetails);

        if (HeaderValue.RequiresExtendedValue(principal.UserDetails))
        {
            requestMessage.Headers.Add(Headers.PrincipalNameExtended, userDetails);
        }
    }

    /// <summary>Adds AuthProxy's protected browser-session context to a copy of the outbound envelope.</summary>
    /// <param name="principal">The envelope to enrich.</param>
    /// <param name="context">The authenticated request.</param>
    /// <returns>The enriched envelope, or the original for a non-cookie credential.</returns>
    internal static ClientPrincipal WithSessionContext(this ClientPrincipal principal, HttpContext context)
    {
        var result = context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult;
        if (result?.Ticket?.AuthenticationScheme != CookieAuthenticationDefaults.AuthenticationScheme)
        {
            return principal;
        }

        var claims = principal.Claims.Where(_ => !SessionClaims.IsForwardedSessionContext(_.Type)).ToList();
        if (SessionStart.TryRead(result.Properties, out var started))
        {
            claims.Add(new ClientPrincipalClaim { Type = SessionClaims.Started, Value = started.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture) });
        }
        if (SessionProvider.TryRead(context.User, result.Properties, out var provider))
        {
            claims.Add(new ClientPrincipalClaim { Type = SessionClaims.SignInProvider, Value = provider });
        }

        return new ClientPrincipal
        {
            IdentityProvider = principal.IdentityProvider,
            UserId = principal.UserId,
            UserDetails = principal.UserDetails,
            UserRoles = principal.UserRoles,
            Claims = claims,
            AccountProvider = principal.AccountProvider
        };
    }

    /// <summary>Adds roles to a copy of the outbound envelope.</summary>
    /// <param name="principal">The envelope to add to.</param>
    /// <param name="roles">The roles to add.</param>
    /// <returns>A copy carrying the union of the envelope's roles and <paramref name="roles"/>, or the original when there is nothing to add.</returns>
    /// <remarks>
    /// Always a copy: the principal of an on-behalf session is shared by every request of the session, and the roles
    /// added for one service must never reach another.
    /// </remarks>
    internal static ClientPrincipal WithAdditionalRoles(this ClientPrincipal principal, IReadOnlyCollection<string> roles)
    {
        if (roles.Count == 0)
        {
            return principal;
        }

        return new ClientPrincipal
        {
            IdentityProvider = principal.IdentityProvider,
            UserId = principal.UserId,
            UserDetails = principal.UserDetails,
            UserRoles = principal.UserRoles.Concat(roles).Distinct(StringComparer.Ordinal).ToArray(),
            Claims = principal.Claims,
            AccountProvider = principal.AccountProvider
        };
    }

    static CanonicalIdentityResolution? ResolveCanonicalIdentity(HttpContext context, ClaimsPrincipal user, string? authenticationScheme) =>
        context.RequestServices is { } requestServices
            ? requestServices.GetService<ICanonicalIdentityResolver>()?.Resolve(user, authenticationScheme)
            : null;

    static bool HasCanonicalIdentityAndPrincipal(CanonicalIdentityResolution resolution) =>
        resolution.Succeeded && resolution.Identity is not null && resolution.Principal is not null;

    static IEnumerable<string> ResolveRoles(ClaimsPrincipal user, bool isCanonical) =>
        user.Claims
            .Where(claim => IsRoleClaim(claim.Type, isCanonical))
            .Select(c => c.Value)
            .Concat(["anonymous", "authenticated"])
            .Distinct();

    /// <summary>
    /// The bearer-route namespace means "authenticated on a bearer route". A browser session's provider does not
    /// get to say that, so its claims in that namespace are never forwarded. The session namespace is AuthProxy's
    /// own record of how the session was signed in and stays inside the proxy.
    /// A provider's own auth_time is never forwarded: the only one a receiver may see is the time AuthProxy
    /// validated and recorded for the session, carried inside the signed principal.
    /// </summary>
    /// <param name="user">The principal to forward.</param>
    /// <param name="isCanonical">Whether the principal was resolved through a canonical identity.</param>
    /// <param name="authenticationTime">The authentication time AuthProxy recorded for the session, if any.</param>
    /// <returns>The claims a receiver may see.</returns>
    static IEnumerable<ClientPrincipalClaim> ResolveForwardedClaims(ClaimsPrincipal user, bool isCanonical, string? authenticationTime)
    {
        var claims = user.Claims
            .Where(c => !IsRoleClaim(c.Type, isCanonical) && !IsReservedSessionMetadata(c.Type) && !IsAuthenticationTime(c.Type))
            .Select(c => new ClientPrincipalClaim { Type = c.Type, Value = c.Value });

        return authenticationTime is null
            ? claims
            : claims.Append(new ClientPrincipalClaim { Type = AuthenticationTimeClaim, Value = authenticationTime });
    }

    static string? ResolveAuthenticationTime(ClaimsPrincipal user, AuthenticationProperties? properties, string? authenticationScheme) =>
        string.Equals(authenticationScheme, CookieAuthenticationDefaults.AuthenticationScheme, StringComparison.Ordinal)
        && SessionAuthenticationTime.TryRead(user, properties, out var sessionTime)
            ? sessionTime.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)
            : null;

    static string ResolveUserId(ClaimsPrincipal user, CanonicalFederatedIdentity? identity) =>
        identity?.Subject
        ?? user.FindFirst("oid")?.Value
        ?? user.FindFirst("sub")?.Value
        ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value
        ?? string.Empty;

    static string ResolveUserDetails(ClaimsPrincipal user) =>
        user.FindFirst("preferred_username")?.Value
        ?? user.FindFirst("email")?.Value
        ?? user.FindFirst(ClaimTypes.Email)?.Value
        ?? user.FindFirst("name")?.Value
        ?? user.FindFirst(ClaimTypes.Name)?.Value
        ?? user.Identity?.Name
        ?? string.Empty;

    static bool IsAuthenticationTime(string claimType) =>
        string.Equals(claimType, AuthenticationTimeClaim, StringComparison.OrdinalIgnoreCase);

    static bool IsReservedSessionMetadata(string claimType) =>
        BearerRouteClaims.IsReserved(claimType) || SessionClaims.IsReserved(claimType);

    /// <summary>
    /// Only a browser session records the provider that names its account; every other principal binds by its identity provider.
    /// </summary>
    /// <param name="user">The principal to bind.</param>
    /// <param name="properties">The authentication properties of the session, when there are any.</param>
    /// <param name="authenticationScheme">The scheme that authenticated the principal.</param>
    /// <param name="isCanonical">Whether the principal already carries a canonical identity.</param>
    /// <returns>The recorded session provider, an empty string when unrecorded, or null for other principals.</returns>
    static string? GetAccountProvider(ClaimsPrincipal user, AuthenticationProperties? properties, string? authenticationScheme, bool isCanonical)
    {
        if (isCanonical || !string.Equals(authenticationScheme, CookieAuthenticationDefaults.AuthenticationScheme, StringComparison.Ordinal))
        {
            return null;
        }

        return SessionProvider.TryRead(user, properties, out var sessionScheme) ? sessionScheme : string.Empty;
    }

    static bool IsRoleClaim(string claimType, bool isCanonical) =>
        string.Equals(claimType, ClaimTypes.Role, StringComparison.Ordinal)
        || (isCanonical
            && (string.Equals(claimType, "role", StringComparison.Ordinal)
                || string.Equals(claimType, "roles", StringComparison.Ordinal)));
}
