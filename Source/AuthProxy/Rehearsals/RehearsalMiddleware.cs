// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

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

        context.SetForwardedRehearsal(await resolver.Resolve(context));
        await next(context);
    }
}
