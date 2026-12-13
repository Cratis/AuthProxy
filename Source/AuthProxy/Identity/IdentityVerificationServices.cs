// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Identifies the participating services whose positive verdicts are required to authorize a caller.
/// </summary>
internal static class IdentityVerificationServices
{
    /// <summary>
    /// Gets the Required services in a stable order for authorization records and result-cache keys.
    /// </summary>
    /// <param name="configuration">The configuration being resolved against.</param>
    /// <returns>The sorted configured service names, and the labels of Required role authorities.</returns>
    /// <remarks>
    /// A Required role authority is a verifier in its own right, so it is listed beside the services under the label
    /// <c language="text">service:authority</c>: a remembered authorization proves only the verifiers it was produced under.
    /// </remarks>
    internal static string[] Required(C.AuthProxy configuration) => configuration.Services
        .Where(_ => _.Value.ParticipatesInIdentityResolution && _.Value.IdentityVerification == C.IdentityVerificationMode.Required)
        .Select(_ => _.Key)
        .Concat(configuration.Services.SelectMany(service => service.Value.RoleAuthorities
            .Where(authority => authority.IsRequired)
            .Select(authority => RoleAuthorityAsker.Label(service.Key, authority))))
        .Order(StringComparer.Ordinal)
        .ToArray();
}
