// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Links;
using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Turns a failed identity-provider round-trip into an answer a person can act on, instead of the
/// unhandled <see cref="Exception"/> the remote authentication handler would otherwise throw — which
/// surfaces in the browser as a blank 500 page.
/// </summary>
/// <remarks>
/// A remote sign-in fails for reasons the person in front of the browser cannot see: a correlation cookie
/// that a previous half-cleared session left stale, an OAuth state that expired in another tab, a consent
/// prompt they declined. Whatever the cause, the recovery is the same — start a fresh sign-in — so every
/// failure clears the transient handshake cookies (removing the very state that poisons retries) and
/// redirects to the provider-selection page with a <see cref="SignInFailureReason"/> the page can show.
/// The log records the scheme and a bounded reason without recording provider-supplied details.
/// </remarks>
public static class RemoteAuthenticationFailureHandler
{
    static readonly HashSet<string> _knownProtocolErrors = new(StringComparer.Ordinal)
    {
        "access_denied", "invalid_request", "unauthorized_client", "unsupported_response_type", "invalid_scope",
        "server_error", "temporarily_unavailable", "invalid_client", "invalid_grant", "unsupported_grant_type",
        "login_required", "consent_required", "interaction_required", "account_selection_required",
        "invalid_request_uri", "invalid_request_object", "request_not_supported", "request_uri_not_supported",
        "registration_not_supported"
    };

    /// <summary>
    /// Handles a failed remote authentication round-trip (correlation failure, invalid state, provider
    /// error) by clearing the handshake cookies and redirecting to provider selection.
    /// </summary>
    /// <param name="context">The failure context raised by the remote authentication handler.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public static Task HandleRemoteFailure(RemoteFailureContext context)
    {
        GetLogger(context.HttpContext).RemoteSignInFailed(context.Scheme.Name, GetReasonCode(context.Failure));
        return Handle(context, context.Properties, SignInFailureReason.RemoteFailure);
    }

    /// <summary>
    /// Handles the identity provider reporting that access was denied — typically the person cancelling
    /// the sign-in or declining consent — by clearing the handshake cookies and redirecting to provider
    /// selection.
    /// </summary>
    /// <param name="context">The access-denied context raised by the remote authentication handler.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public static Task HandleAccessDenied(AccessDeniedContext context)
    {
        GetLogger(context.HttpContext).RemoteSignInAccessDenied(context.Scheme.Name);
        return Handle(context, context.Properties, SignInFailureReason.AccessDenied);
    }

    /// <summary>
    /// Refuses a ticket the provider callback delivered, answering exactly like <see cref="HandleRemoteFailure"/>.
    /// </summary>
    /// <param name="context">The ticket-received context to refuse.</param>
    /// <param name="message">Why the ticket is refused, for the log.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    /// <remarks>
    /// Failing the context from the ticket-received event does not raise the remote-failure event and does not
    /// stop the handler from signing in, so the refusal is answered here and the response is marked handled.
    /// </remarks>
    internal static Task RefuseTicket(TicketReceivedContext context, string message)
    {
        GetLogger(context.HttpContext).RemoteSignInFailed(context.Scheme.Name, message);
        return Handle(context, context.Properties, SignInFailureReason.RemoteFailure);
    }

    /// <summary>
    /// Builds the provider-selection location a failed sign-in redirects to.
    /// </summary>
    /// <param name="reason">The failure reason to carry.</param>
    /// <param name="returnUrl">The validated same-site relative destination to resume after a successful retry.</param>
    /// <returns>The relative location.</returns>
    internal static string FailedSignInLocation(string reason, string returnUrl)
    {
        var location = $"{WellKnownPaths.LoginPage}?{SignInFailureReason.QueryKey}={reason}";
        return returnUrl == RelativeRedirect.ApplicationRoot
            ? location
            : $"{location}&returnUrl={Uri.EscapeDataString(returnUrl)}";
    }

    static async Task Handle(
        HandleRequestContext<RemoteAuthenticationOptions> context,
        AuthenticationProperties? properties,
        string reason)
    {
        // The transient correlation/state cookies are what a retry trips over, and the provider callback is
        // the one request where even legacy path-scoped stragglers are visible — clear them all here.
        TransientAuthenticationCookies.Clear(context.HttpContext);

        // A failed link challenge is not a failed sign-in. The person still holds their primary session,
        // and the provider-selection page would answer with full sign-ins — offering to *replace* the very
        // session the link was preserving, and looping straight back into whatever failed. The link flow
        // ends here instead, on its failure page, which also tells an embedding selection page the attempt
        // is over so it can offer a retry.
        if (properties?.Items.TryGetValue(LinkMiddleware.LinkModePropertyKey, out var linkMode) == true
            && linkMode == "true")
        {
            GetLogger(context.HttpContext).LinkChallengeFailed(context.Scheme.Name);
            await LinkFlowPages.WriteFailed(context.HttpContext);
            context.HandleResponse();
            return;
        }

        // Carry the original destination forward when the challenge recorded one, so a successful retry
        // still lands where the person was heading. The value comes from protected authentication state,
        // but it is validated as same-site relative all the same.
        var returnUrl = RelativeRedirect.Resolve(properties?.RedirectUri);
        var location = FailedSignInLocation(reason, returnUrl);

        if (properties is not null && FreshAuthenticationChallenge.TryGetMaxAge(properties, out var maxAge))
        {
            location = Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(
                FreshAuthenticationChallenge.Login(null, returnUrl, maxAge), SignInFailureReason.QueryKey, reason);
        }
        context.Response.Redirect(location);
        context.HandleResponse();
    }

    /// <summary>
    /// Gets a bounded reason code for a remote failure. ASP.NET Core sets <c language="csharp">Data["error"]</c> on OAuth and OpenID Connect
    /// protocol failures; only known protocol error codes are returned, never provider-supplied text.
    /// </summary>
    /// <param name="failure">The failure, if any.</param>
    /// <returns>The protocol error code, the failure type name, or <c language="text">other</c>.</returns>
    static string GetReasonCode(Exception? failure) => failure?.Data["error"] switch
    {
        null => failure?.GetType().Name ?? "other",
        string error when _knownProtocolErrors.Contains(error) => error,
        _ => "other"
    };

    static ILogger GetLogger(HttpContext context) =>
        context.RequestServices
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger(typeof(RemoteAuthenticationFailureHandler).FullName!);
}
