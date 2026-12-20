// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;
using Cratis.AuthProxy.ErrorPages;
using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Middleware that resolves identity details for every authenticated request:
/// enriches the principal, calls <c language="text">/.cratis/me</c> on configured services, and
/// writes the result to the <c language="text">.cratis-identity</c> response cookie.
/// </summary>
/// <param name="next">The next middleware in the pipeline.</param>
/// <param name="config">The auth proxy configuration monitor.</param>
/// <param name="authentication">The authentication provider configuration monitor.</param>
/// <param name="identityDetailsResolver">The identity details resolver.</param>
/// <param name="errorPageProvider">The error page provider used to serve custom error pages.</param>
/// <param name="logger">The logger.</param>
/// <remarks>
/// Resolution is keyed by principal <em>and</em> tenant, so it needs both. While the call was enrichment
/// only, having no tenant to ask about meant there was nothing to enrich with and skipping was harmless.
/// Once a service's answer is an authorization decision it stops being harmless: skipping the call skips the
/// decision, and the request is forwarded to the application with nobody having said the caller may be
/// there. A deployment that requires verification therefore refuses a tenant-less authenticated request
/// rather than passing it on — see <see cref="MustBeVerified"/> for the paths that are exempt and why.
/// </remarks>
public class IdentityMiddleware(
    RequestDelegate next,
    IOptionsMonitor<C.AuthProxy> config,
    IOptionsMonitor<C.Authentication> authentication,
    IIdentityDetailsResolver identityDetailsResolver,
    IErrorPageProvider errorPageProvider,
    ILogger<IdentityMiddleware> logger)
{
    /// <summary>
    /// The <see cref="HttpContext.Items"/> key the resolver sets when verification could not be completed, as opposed to
    /// the service refusing the caller.
    /// </summary>
    internal const string VerificationUnavailableItemKey = "Cratis.AuthProxy.IdentityVerificationUnavailable";

    /// <inheritdoc cref="IMiddleware.InvokeAsync"/>
    public async Task InvokeAsync(HttpContext context)
    {
        var principal = context.BuildClientPrincipal();
        var tenantId = context.Items.TryGetValue(TenancyMiddleware.TenantIdItemKey, out var t) ? t as string : null;

        if (principal is not null)
        {
            var current = config.CurrentValue;

            if (string.IsNullOrWhiteSpace(tenantId))
            {
                if (MustBeVerified(context, current))
                {
                    logger.RequiredIdentityResolutionDenied(
                        current.Services.Where(_ => _.Value.ParticipatesInIdentityResolution && _.Value.IdentityVerification == C.IdentityVerificationMode.Required).Select(_ => _.Key),
                        "NoResolvedTenant");

                    await Refuse(context, current);
                    return;
                }
            }
            else
            {
                var result = await identityDetailsResolver.Resolve(context, principal, tenantId);
                if (!result.IsAuthorized)
                {
                    await Refuse(context, current);
                    return;
                }
            }
        }

        await next(context);
    }

    /// <summary>
    /// Determines whether an authenticated request that resolved no tenant must be refused.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="config">The current configuration.</param>
    /// <returns><see langword="true"/> when the request must be refused; otherwise <see langword="false"/>.</returns>
    /// <remarks>
    /// Only a deployment that requires verification refuses here. Under enrichment there is nothing to
    /// enforce, and refusing would break every tenant-less flow for no gain.
    /// <para>
    /// Two kinds of path are exempt even then. A path a service declares in
    /// <see cref="C.Service.AnonymousPaths"/> is declared to be served without a session at all, so
    /// demanding an identity verdict for it would contradict the declaration that put it there — this is the
    /// one deliberate exemption, and it is documented as such. AuthProxy's own authentication, invite and
    /// registration surfaces are exempt because they are answered by AuthProxy and never forwarded to a
    /// service: a signed-in caller with no organization has to be able to reach the provider selection page
    /// to sign in somewhere else, and refusing there would strand them.
    /// </para>
    /// <para>
    /// Everything else is refused, including the ordinary application paths a tenant-less request can still
    /// reach — most notably one carrying a pending-invite or pending-registration cookie, which suppresses
    /// the tenancy refusal for the benefit of the onboarding exchange and does not stop the request being
    /// forwarded when that exchange does not claim it.
    /// </para>
    /// </remarks>
    static bool MustBeVerified(HttpContext context, C.AuthProxy config) =>
        config.RequiresIdentityVerification
        && !context.IsAnonymousPath(config)
        && !context.IsAuthenticationUI()
        && !context.IsInvitation()
        && !context.IsRegistration()
        && !context.IsTenantlessService(config);

    async Task Refuse(HttpContext context, C.AuthProxy config)
    {
        // The service could not be asked. Nobody refused anyone: say that the service is unavailable, and keep the
        // session, so the person is let straight back in when it recovers.
        if (context.Items.ContainsKey(VerificationUnavailableItemKey))
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.RetryAfter = "30";
            await errorPageProvider.WriteErrorPageAsync(
                context,
                WellKnownPageNames.ServiceUnavailable,
                StatusCodes.Status503ServiceUnavailable);
            return;
        }

        // During an on-behalf session the identity refused is the represented user's, not the actor's. The on-behalf
        // session ends; the actor's own session is not theirs to lose over it.
        if (context.TryGetOnBehalf(out _))
        {
            await OnBehalfSessionTermination.End(context, OnBehalfSessionEndReason.RepresentedIdentityDenied);
            context.Response.Headers[Headers.OnBehalfEnded] = OnBehalfSessionEndReason.RepresentedIdentityDenied.ToWireValue();
        }
        else if (DeniedSignInResponse.Applies(context, authentication.CurrentValue))
        {
            await DeniedSignInResponse.Write(context, config);
            return;
        }
        else if (config.Session.TerminateOnIdentityDenial)
        {
            await SessionTermination.SignOutAndClearCookies(context, config.Session, config.Logout);
        }

        await errorPageProvider.WriteErrorPageAsync(
            context,
            WellKnownPageNames.Forbidden,
            StatusCodes.Status403Forbidden);
    }
}
