// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.BearerRoutes;
using Cratis.AuthProxy.ForwardedIdentity;
using Cratis.AuthProxy.OnBehalfSessions;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Serves the rehearsal endpoints and resolves the rehearsal every other request runs with.
/// </summary>
/// <remarks>
/// Placed at the end of the identity pipeline, after tenancy and identity verification, so a selection is confirmed in
/// the request's tenant and only for a caller who is allowed in at all. What it resolves is written to the proxied
/// request by the identity transform, and covered by the forwarded-identity proof.
/// </remarks>
/// <param name="next">The next middleware.</param>
/// <param name="endpoints">The rehearsal endpoints.</param>
/// <param name="resolver">The per-request rehearsal resolver.</param>
public class RehearsalMiddleware(RequestDelegate next, RehearsalEndpoints endpoints, RehearsalResolver resolver)
{
    /// <inheritdoc cref="IMiddleware.InvokeAsync"/>
    public async Task InvokeAsync(HttpContext context)
    {
        if (await endpoints.TryHandle(context))
        {
            return;
        }

        var rehearsal = await resolver.Resolve(context);
        if (!TryCaptureForwardingDecision(context, rehearsal))
        {
            MachineResponse.RehearsalUnsupported(context);
            return;
        }

        context.SetForwardedRehearsal(rehearsal);
        await next(context);
    }

    static bool TryCaptureForwardingDecision(HttpContext context, ForwardedRehearsal rehearsal)
    {
        // No service on the route means an endpoint AuthProxy answers itself (such as /.cratis/me): nothing reaches a
        // backend, so the rehearsal cannot run in production there. Refusing would break on-behalf sessions instead.
        if (rehearsal.IsEmpty || ServiceSelection.FromRoute(context) is not { } serviceName)
        {
            return true;
        }

        var config = context.RequestServices.GetRequiredService<IOptionsMonitor<C.AuthProxy>>().CurrentValue;
        config.Services.TryGetValue(serviceName, out var service);
        if (!RehearsalHeaders.AreForwardedTo(service) || AnonymousPaths.IsAnonymousRoute(context))
        {
            return rehearsal.Rehearsal is null || !IsMachineOrDelegated(context);
        }

        // The header and its proof must use the same decision, even if options reload before forwarding.
        context.Features.Set(new ForwardedIdentitySigningSnapshot(service!.ForwardedIdentity, rehearsal.Rehearsal));
        return true;
    }

    static bool IsMachineOrDelegated(HttpContext context) =>
        RehearsalResolver.TryGetMachineClient(context, out _) || context.TryGetOnBehalf(out _);
}
