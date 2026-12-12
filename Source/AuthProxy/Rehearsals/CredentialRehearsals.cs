// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Finds the rehearsal a client that is not a browser runs in. Such a client never chooses one with a header: the
/// rehearsal comes from its credential, or from its client registration, or it is production.
/// </summary>
public static class CredentialRehearsals
{
    /// <summary>
    /// Finds the rehearsal for a token presented on a bearer route.
    /// </summary>
    /// <remarks>
    /// Precedence: a rehearsal the token names (a <see cref="C.BearerRouteRehearsals.ClaimType"/> claim, or a scope or role
    /// <see cref="C.BearerRouteRehearsals.ScopePrefix"/><c language="text">&lt;Name&gt;</c>), then the client registration in
    /// <see cref="C.Rehearsals.Clients"/>, then production. A token naming two rehearsals, naming something that is not a
    /// rehearsal name, or naming one while the operator lock is closed is refused, never quietly run in production.
    /// </remarks>
    /// <param name="claims">The token's claims as type and value.</param>
    /// <param name="scopes">The token's scopes.</param>
    /// <param name="clientId">The client the token was issued to, if known.</param>
    /// <param name="route">The bearer route.</param>
    /// <param name="rehearsals">The rehearsal configuration.</param>
    /// <param name="selectionOpen">Whether the operator lock is open, from <see cref="IRehearsalSelectionLock"/>.</param>
    /// <returns>The rehearsal, or the refusal.</returns>
    public static CredentialRehearsal ForBearerToken(
        IEnumerable<(string Type, string Value)> claims,
        IEnumerable<string> scopes,
        string? clientId,
        C.BearerRoute route,
        C.Rehearsals rehearsals,
        bool selectionOpen)
    {
        var settings = route.Rehearsals ?? new C.BearerRouteRehearsals();
        var claimed = Claimed(claims.ToArray(), scopes, settings).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (claimed.Length > 1)
        {
            return CredentialRehearsal.Ambiguous;
        }

        if (claimed.Length == 1)
        {
            return !RehearsalName.IsValid(claimed[0])
                ? CredentialRehearsal.Invalid
                : selectionOpen ? new(claimed[0]) : CredentialRehearsal.Disabled;
        }

        return new(ForClient(clientId, rehearsals, selectionOpen));
    }

    /// <summary>
    /// Finds the rehearsal of a registered machine client.
    /// </summary>
    /// <param name="clientId">The client.</param>
    /// <param name="rehearsals">The rehearsal configuration.</param>
    /// <param name="selectionOpen">Whether the operator lock is open, from <see cref="IRehearsalSelectionLock"/>.</param>
    /// <returns>The rehearsal, or <see langword="null"/> for production.</returns>
    public static string? ForClient(string? clientId, C.Rehearsals rehearsals, bool selectionOpen) =>
        selectionOpen
        && !string.IsNullOrEmpty(clientId)
        && rehearsals.Clients.TryGetValue(clientId, out var rehearsal)
        && RehearsalName.IsValid(rehearsal)
            ? rehearsal
            : null;

    static IEnumerable<string> Claimed((string Type, string Value)[] claims, IEnumerable<string> scopes, C.BearerRouteRehearsals settings)
    {
        if (!string.IsNullOrEmpty(settings.ClaimType))
        {
            foreach (var claim in claims.Where(_ => string.Equals(_.Type, settings.ClaimType, StringComparison.Ordinal)))
            {
                yield return claim.Value;
            }
        }

        if (string.IsNullOrEmpty(settings.ScopePrefix))
        {
            yield break;
        }

        var roles = claims.Where(_ => BearerRoutes.RoleClaims.Is(_.Type)).Select(_ => _.Value);
        foreach (var value in scopes.Concat(roles).Where(_ => _.StartsWith(settings.ScopePrefix, StringComparison.Ordinal)))
        {
            yield return value[settings.ScopePrefix.Length..];
        }
    }
}
