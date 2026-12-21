// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.Identity;
using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.Links;

/// <summary>
/// Carries the forwarded identity of the browser account that confirmed a link through protected challenge state.
/// </summary>
static class LinkConfirmingAccount
{
    /// <summary>
    /// The challenge property holding the confirming account's user id.
    /// </summary>
    internal const string UserIdKey = StatePrefix + "UserId";

    /// <summary>
    /// The challenge property holding the confirming account's identity provider.
    /// </summary>
    internal const string IdentityProviderKey = StatePrefix + "IdentityProvider";

    const string StatePrefix = "Cratis.AuthProxy.LinkConfirmingAccount.";
    const string ProviderKey = StatePrefix + "ProviderKey";
    const string IssuerKey = StatePrefix + "Issuer";
    const string SignInProviderKey = StatePrefix + "SignInProvider";

    /// <summary>
    /// Binds the challenge to the browser account and records the same identity fields as its forwarded principal.
    /// </summary>
    /// <param name="context">The link confirmation request.</param>
    /// <param name="session">The ticket read from the browser session cookie.</param>
    /// <param name="challenge">The protected properties that will be carried to the provider callback.</param>
    /// <returns>Whether the browser session identifies a confirming account.</returns>
    internal static bool TryCapture(HttpContext context, AuthenticationTicket? session, AuthenticationProperties challenge)
    {
        if (session is null || !LinkSessionBinding.TryCreate(session.Principal, out var binding))
        {
            return false;
        }

        var actor = context.BuildClientPrincipal(session.Principal, session.AuthenticationScheme, session.Properties);
        if (actor is null || string.IsNullOrWhiteSpace(actor.UserId))
        {
            return false;
        }

        challenge.SetString(LinkMiddleware.LinkSessionBindingPropertyKey, binding);
        challenge.SetString(UserIdKey, actor.UserId);
        challenge.SetString(IdentityProviderKey, actor.IdentityProvider);
        challenge.SetString(ProviderKey, ReadClaim(actor, CanonicalIdentityClaims.ProviderKey));
        challenge.SetString(IssuerKey, ReadClaim(actor, CanonicalIdentityClaims.Issuer) ?? ReadClaim(actor, "iss"));

        if (SessionProvider.TryRead(session.Principal, session.Properties, out var scheme))
        {
            challenge.SetString(SignInProviderKey, scheme);
        }

        return true;
    }

    /// <summary>
    /// Reads the confirming account for the exchange payload.
    /// </summary>
    /// <param name="challenge">The round-tripped challenge properties.</param>
    /// <returns>
    /// The wire fields for the confirming account, or <see langword="null"/> when none was recorded, in which case the exchange is refused.
    /// </returns>
    internal static Dictionary<string, string>? Read(AuthenticationProperties challenge)
    {
        if (challenge.GetString(UserIdKey) is not { } userId || challenge.GetString(IdentityProviderKey) is not { } identityProvider)
        {
            return null;
        }

        var account = new Dictionary<string, string> { ["userId"] = userId, ["identityProvider"] = identityProvider };
        if (challenge.GetString(ProviderKey) is { } providerKey)
        {
            account["providerKey"] = providerKey;
        }

        if (challenge.GetString(IssuerKey) is { } issuer)
        {
            account["issuer"] = issuer;
        }

        if (challenge.GetString(SignInProviderKey) is { } signInProvider)
        {
            account["signInProvider"] = signInProvider;
        }

        return account;
    }

    static string? ReadClaim(ClientPrincipal actor, string type) =>
        actor.Claims.FirstOrDefault(_ => _.Type == type && !string.IsNullOrWhiteSpace(_.Value))?.Value;
}
