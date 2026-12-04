// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ErrorPages;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Builds the <em>Use another account</em> action of a page a person can only leave by coming back as somebody else.
/// </summary>
/// <remarks>
/// The provider is the one the session itself records (<see cref="SessionProvider"/>), never one the request names —
/// the same reading <see cref="DeniedSignInResponse"/> establishes. A session whose provider cannot be read yields no
/// link at all, so the page hides the action rather than offering a broken one.
/// </remarks>
public static class AnotherAccountChallenge
{
    /// <summary>The substitution token carrying the action's address.</summary>
    public const string UrlToken = "{{useAnotherAccountUrl}}";

    /// <summary>The substitution token that hides the action when there is none.</summary>
    public const string HiddenToken = "{{useAnotherAccountHidden}}";

    /// <summary>
    /// Builds the substitutions of the action for the session authenticating the request.
    /// </summary>
    /// <param name="context">The current request.</param>
    /// <param name="returnUrl">Where the person lands after signing in again.</param>
    /// <returns>The substitutions; the action is hidden when no provider can be read.</returns>
    public static IReadOnlyDictionary<string, string> ForSession(HttpContext context, string returnUrl = "/")
    {
        var properties = context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Properties;
        return TryResolveScheme(context, properties, out var scheme)
            ? ForScheme(scheme, returnUrl)
            : Hidden();
    }

    /// <summary>
    /// Builds the substitutions of the action for a named provider scheme.
    /// </summary>
    /// <param name="scheme">The provider scheme to challenge again.</param>
    /// <param name="returnUrl">Where the person lands after signing in again.</param>
    /// <param name="hint">The account to steer the provider to, when one may be disclosed.</param>
    /// <returns>The substitutions.</returns>
    public static IReadOnlyDictionary<string, string> ForScheme(string scheme, string returnUrl = "/", string? hint = null) =>
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [UrlToken] = DisplaySubstitution.EncodeLocalAction(LoginHintChallenge.Login(scheme, RelativeRedirect.Resolve(returnUrl), hint)),
            [HiddenToken] = string.Empty
        };

    /// <summary>
    /// Builds the substitutions that hide the action.
    /// </summary>
    /// <returns>The substitutions.</returns>
    public static IReadOnlyDictionary<string, string> Hidden() =>
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [UrlToken] = string.Empty,
            [HiddenToken] = "hidden"
        };

    static bool TryResolveScheme(HttpContext context, AuthenticationProperties? properties, out string scheme)
    {
        scheme = string.Empty;
        if (!SessionProvider.TryRead(context.User, properties, out var recorded))
        {
            return false;
        }

        var authentication = context.RequestServices.GetService<IOptionsMonitor<C.Authentication>>()?.CurrentValue;
        if (authentication is null)
        {
            return false;
        }

        var matches = authentication.OidcProviders.Select(_ => _.Name)
            .Concat(authentication.OAuthProviders.Select(_ => _.Name))
            .Count(name => OidcProviderScheme.FromName(name) == recorded);

        scheme = matches == 1 ? recorded : string.Empty;
        return matches == 1;
    }
}
