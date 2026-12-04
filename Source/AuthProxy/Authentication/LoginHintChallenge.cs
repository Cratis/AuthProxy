// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;

namespace Cratis.AuthProxy.Authentication;

/// <summary>Carries a bounded per-request login hint through protected provider state.</summary>
/// <remarks>
/// The hint only ever steers the identity provider's own account selection: it is written into the outgoing
/// authorization request and nothing reads it back as a claim, a subject or a tenant. It exists because a browser
/// holding several accounts at one provider silently returns whichever is that provider's current default, which is
/// how a hand-off from another application completes as an account nobody asked for.
/// <para>
/// The shape follows <see cref="FreshAuthenticationChallenge"/>: a query key, an <see cref="Apply"/> into
/// <see cref="AuthenticationProperties.Items"/>, re-validation on read, a <see cref="Preserve"/> across the
/// callback-host bounce, and an explicit refusal rather than a silent drop.
/// </para>
/// </remarks>
internal static class LoginHintChallenge
{
    /// <summary>The query key naming the account the hand-off expects the provider to use.</summary>
    internal const string QueryKey = "login_hint";

    /// <summary>The query key requesting the provider's own account chooser.</summary>
    internal const string SelectAccountQueryKey = "select_account";

    /// <summary>The longest hint accepted. Longer than any address or subject a provider issues.</summary>
    internal const int MaximumLength = 256;

    /// <summary>The hint inside protected remote state.</summary>
    internal const string PropertyKey = ".cratis.hint.login";

    /// <summary>The account-chooser request inside protected remote state.</summary>
    internal const string SelectAccountPropertyKey = ".cratis.hint.select-account";

    /// <summary>
    /// Determines whether a hint is within bounds and drawn from the allowed characters.
    /// </summary>
    /// <param name="hint">The candidate hint.</param>
    /// <returns><see langword="true"/> when the value may be forwarded; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// The allow-list is the one <see cref="Invites.InvitationPageEmails"/> already applies to a displayed address, which
    /// covers an e-mail address, a Google or Entra subject identifier and a GitHub login, and excludes every character
    /// that could extend or split the authorization request it is written into.
    /// </remarks>
    internal static bool IsWellFormed(string? hint) =>
        !string.IsNullOrEmpty(hint)
        && hint.Length <= MaximumLength
        && string.Equals(hint, hint.Trim(), StringComparison.Ordinal)
        && hint.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '+' or '-' or '@');

    /// <summary>
    /// Determines whether the request carries a hint that cannot be forwarded.
    /// </summary>
    /// <param name="context">The request context.</param>
    /// <returns><see langword="true"/> when a hint is present and malformed.</returns>
    /// <remarks>
    /// A malformed hint is refused rather than dropped. Dropping it leaves the sign-in to complete as whichever
    /// account the provider defaults to, which is exactly the silent wrong-account outcome the hint exists to end.
    /// </remarks>
    internal static bool IsRefused(HttpContext context) =>
        context.Request.Query.ContainsKey(QueryKey) && !IsWellFormed(context.Request.Query[QueryKey].ToString());

    /// <summary>
    /// Copies the bounded hint and the account-chooser request into protected challenge properties.
    /// </summary>
    /// <param name="context">The request context.</param>
    /// <param name="properties">The protected challenge properties.</param>
    /// <returns><see langword="false"/> when a present hint is malformed and nothing was recorded; otherwise <see langword="true"/>.</returns>
    internal static bool TryApply(HttpContext context, AuthenticationProperties properties)
    {
        if (IsRefused(context))
        {
            return false;
        }

        var hint = context.Request.Query[QueryKey].ToString();
        if (IsWellFormed(hint))
        {
            properties.Items[PropertyKey] = hint;
        }

        if (context.Request.Query[SelectAccountQueryKey] == "1")
        {
            properties.Items[SelectAccountPropertyKey] = "1";
        }

        return true;
    }

    /// <summary>
    /// Records an already verified hint, for a retry whose expected account came from protected state.
    /// </summary>
    /// <param name="properties">The protected challenge properties.</param>
    /// <param name="hint">The hint to record.</param>
    internal static void Apply(AuthenticationProperties properties, string? hint)
    {
        if (IsWellFormed(hint))
        {
            properties.Items[PropertyKey] = hint;
        }
    }

    /// <summary>
    /// Reads the bounded hint from protected state, re-validating it.
    /// </summary>
    /// <param name="properties">The protected challenge properties.</param>
    /// <param name="hint">The recorded hint when one is usable; otherwise empty.</param>
    /// <returns><see langword="true"/> when a usable hint was recorded; otherwise <see langword="false"/>.</returns>
    internal static bool TryGet(AuthenticationProperties? properties, out string hint)
    {
        hint = string.Empty;
        if (properties is null || !properties.Items.TryGetValue(PropertyKey, out var recorded) || !IsWellFormed(recorded))
        {
            return false;
        }

        hint = recorded!;
        return true;
    }

    /// <summary>
    /// Determines whether the provider's own account chooser was requested.
    /// </summary>
    /// <param name="properties">The protected challenge properties.</param>
    /// <returns><see langword="true"/> when a chooser was requested; otherwise <see langword="false"/>.</returns>
    internal static bool SelectAccountRequested(AuthenticationProperties? properties) =>
        properties is not null && properties.Items.TryGetValue(SelectAccountPropertyKey, out var value) && value == "1";

    /// <summary>
    /// Removes the per-request hint from protected state.
    /// </summary>
    /// <param name="properties">The protected properties.</param>
    internal static void Clear(AuthenticationProperties? properties)
    {
        properties?.Items.Remove(PropertyKey);
        properties?.Items.Remove(SelectAccountPropertyKey);
    }

    /// <summary>
    /// Preserves the hint across a callback-host bounce.
    /// </summary>
    /// <param name="context">The request context.</param>
    /// <param name="query">The bounce query parameters.</param>
    internal static void Preserve(HttpContext context, IDictionary<string, string?> query)
    {
        var hint = context.Request.Query[QueryKey].ToString();
        if (IsWellFormed(hint))
        {
            query[QueryKey] = hint;
        }

        if (context.Request.Query[SelectAccountQueryKey] == "1")
        {
            query[SelectAccountQueryKey] = "1";
        }
    }

    /// <summary>
    /// Builds the location that signs in again with the provider's own account chooser.
    /// </summary>
    /// <param name="scheme">The provider scheme to challenge, or null for provider selection.</param>
    /// <param name="returnUrl">The relative destination after authentication.</param>
    /// <param name="hint">The account to steer the provider to, when one may be disclosed.</param>
    /// <param name="selectAccount">Whether the provider's own chooser is requested.</param>
    /// <returns>The login URL.</returns>
    internal static string Login(string? scheme, string returnUrl, string? hint = null, bool selectAccount = true)
    {
        var query = new Dictionary<string, string?>(StringComparer.Ordinal) { ["returnUrl"] = returnUrl };
        if (selectAccount)
        {
            query[SelectAccountQueryKey] = "1";
        }

        if (IsWellFormed(hint))
        {
            query[QueryKey] = hint;
        }

        return QueryHelpers.AddQueryString(
            scheme is null ? WellKnownPaths.LoginPage : $"{WellKnownPaths.LoginPrefix}/{scheme}",
            query);
    }
}
