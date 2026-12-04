// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.ErrorPages;
using Microsoft.AspNetCore.Authentication;

namespace Cratis.AuthProxy.Authentication;

/// <summary>
/// Ends a sign-in hand-off that came back as another account, with a page that says so and a retry that still carries
/// the check.
/// </summary>
/// <remarks>
/// It runs before anything a sign-in does — no link, no invitation, no notification and above all no session — so the
/// wrong account never reaches tenant resolution and never lands on the no-organization page, which is the whole
/// reported symptom. The person is told which account was used and which was expected, and offered the provider's own
/// account chooser.
/// </remarks>
internal static class ExpectedAccountMismatch
{
    /// <summary>How long the re-armed expected account stays usable in the browser.</summary>
    internal static readonly TimeSpan RetryWindow = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Refuses the callback and answers it.
    /// </summary>
    /// <param name="context">The ticket-received context to refuse.</param>
    /// <param name="expected">The verified account the hand-off expected.</param>
    /// <param name="returned">The canonical identity the provider actually returned, when one resolved.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    internal static async Task Answer(TicketReceivedContext context, ExpectedAccount expected, CanonicalFederatedIdentity? returned)
    {
        var services = context.HttpContext.RequestServices;
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ExpectedAccountMismatch).FullName!);
        if (returned is null)
        {
            logger.ExpectedAccountUnresolvable(context.Scheme.Name);
        }
        else
        {
            logger.ExpectedAccountMismatched(
                context.Scheme.Name,
                ExpectedAccountBinding.Fingerprint(returned.Subject),
                ExpectedAccountBinding.Fingerprint(expected.Subject));
        }

        TransientAuthenticationCookies.Clear(context.HttpContext);
        var returnUrl = RelativeRedirect.Resolve(context.Properties?.RedirectUri);
        ReArm(context, expected, returnUrl, services);

        // A sign-in surface is never embeddable: a page offering an account chooser inside somebody's frame is
        // clickjacking bait.
        FrameEmbedding.Deny(context.HttpContext);

        var signedIn = SignedInAccount(context);
        var substitutions = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["{{signedInAccount}}"] = DisplaySubstitution.Encode(signedIn),
            ["{{signedInAccountHidden}}"] = DisplaySubstitution.IsUsableAddress(signedIn) ? string.Empty : "hidden",
            ["{{expectedAccount}}"] = DisplaySubstitution.Encode(expected.Hint),
            ["{{expectedAccountHidden}}"] = DisplaySubstitution.IsUsableAddress(expected.Hint) ? string.Empty : "hidden"
        };
        foreach (var (token, value) in AnotherAccountChallenge.ForScheme(context.Scheme.Name, returnUrl, expected.Hint))
        {
            substitutions[token] = value;
        }

        await services.GetRequiredService<IErrorPageProvider>()
            .WriteErrorPageAsync(context.HttpContext, WellKnownPageNames.AccountMismatch, StatusCodes.Status403Forbidden, substitutions);
        context.HandleResponse();
    }

    static void ReArm(TicketReceivedContext context, ExpectedAccount expected, string returnUrl, IServiceProvider services)
    {
        if (services.GetService<IExpectedAccountProtector>() is not { } protector)
        {
            return;
        }

        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        var state = new ExpectedAccountState(expected.ProviderKey, expected.Subject, expected.Hint, returnUrl, now + RetryWindow);
        context.HttpContext.Response.Cookies.Append(Cookies.ExpectedAccount, protector.Protect(state), new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = context.HttpContext.Request.IsHttps,
            Path = "/",
            MaxAge = RetryWindow
        });
    }

    /// <summary>
    /// Reads the one address the provider asserted for the account that did sign in, for display only.
    /// </summary>
    /// <param name="context">The refused callback.</param>
    /// <returns>The asserted address, or empty when there is none or several.</returns>
    static string SignedInAccount(TicketReceivedContext context) =>
        context.Principal is null ? string.Empty : Invites.InvitationPageEmails.AssertedAddress(context.Principal);
}
