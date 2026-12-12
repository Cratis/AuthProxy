// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net.Http.Headers;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Writes the rehearsal headers of a request about to be forwarded.
/// </summary>
/// <remarks>
/// They are written only for a service that signs forwarded identity with the HMAC proof (<c language="text">v1</c>):
/// AuthProxy then signs the request with that proof's <c language="text">v3</c> extension, which covers all three. A service
/// that is not signed, or that is signed with the <c language="text">v2</c> ES256 proof, which has no version covering them,
/// could not tell them from a forgery, so it is not sent them at all and runs the request in production.
/// </remarks>
public static class RehearsalHeaders
{
    /// <summary>
    /// The headers AuthProxy writes, and that the <c language="text">v3</c> forwarded-identity proof covers. The branch
    /// header is not among them: it is never written.
    /// </summary>
    public static readonly IReadOnlyList<string> Names = [Headers.Rehearsal, Headers.AvailabilityOverrides, Headers.AvailabilityOverridePermission];

    /// <summary>
    /// Checks whether a service receives the rehearsal headers.
    /// </summary>
    /// <param name="service">The service, if known.</param>
    /// <returns><see langword="true"/> when the service verifies a proof that covers them.</returns>
    public static bool AreForwardedTo(C.Service? service) =>
        string.Equals(service?.ForwardedIdentity?.Version, "v1", StringComparison.Ordinal);

    /// <summary>
    /// Replaces whatever rehearsal headers a request carries with the ones resolved for it.
    /// </summary>
    /// <param name="headers">The outbound request headers.</param>
    /// <param name="rehearsal">The resolved rehearsal, or <see langword="null"/> for production without overrides.</param>
    public static void Apply(HttpRequestHeaders headers, ForwardedRehearsal? rehearsal)
    {
        foreach (var name in Names)
        {
            headers.Remove(name);
        }

        headers.Remove(Headers.Branch);

        // Only alongside an identity: a request without one is not signed, and the headers would travel unproven.
        if (rehearsal is null || !headers.NonValidated.Contains(Headers.Principal))
        {
            return;
        }

        if (RehearsalName.IsValid(rehearsal.Rehearsal))
        {
            headers.TryAddWithoutValidation(Headers.Rehearsal, rehearsal.Rehearsal);
        }

        if (AvailabilityOverridesValue.IsWellFormed(rehearsal.ForwardedOverrides))
        {
            headers.TryAddWithoutValidation(Headers.AvailabilityOverrides, rehearsal.ForwardedOverrides);
            headers.TryAddWithoutValidation(Headers.AvailabilityOverridePermission, rehearsal.Permission.ToWireValue());
        }
    }
}
