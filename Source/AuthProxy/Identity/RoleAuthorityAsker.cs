// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Telemetry;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Asks a service's role authorities, in order, which roles its caller has.
/// </summary>
/// <param name="caller">The identity endpoint caller every authority call goes through.</param>
/// <param name="logger">The resolver's logger, so one resolution is explained on one category.</param>
/// <remarks>
/// An authority is called exactly the way a service's own <c language="text">/.cratis/me</c> is — the same forwarded
/// principal, tenant and on-behalf headers, the same back-channel client, a bounded wait — so an authority only has to
/// understand what every service already understands. What its answer is worth is its own setting:
/// <see cref="C.IdentityVerificationMode.Required"/> refuses the caller unless the authority answers an explicit positive,
/// <see cref="C.IdentityVerificationMode.BestEffort"/> only ever contributes roles.
/// </remarks>
public class RoleAuthorityAsker(IdentityEndpointCaller caller, ILogger logger)
{
    /// <summary>
    /// Asks every role authority of the question's service.
    /// </summary>
    /// <param name="question">Who is asking, for which service and tenant.</param>
    /// <param name="cancellationToken">The caller's own request lifetime.</param>
    /// <returns>The roles the authorities contributed, or the authority that refused the caller.</returns>
    public async Task<RoleAuthorityAnswer> Ask(RoleAuthorityQuestion question, CancellationToken cancellationToken)
    {
        List<string> roles = [];
        List<string> verified = [];
        foreach (var authority in question.Service.RoleAuthorities)
        {
            var call = new IdentityEndpointCall(
                question.ServiceName,
                question.Service.Backend?.BaseUrl ?? string.Empty,
                question.Principal,
                question.TenantId,
                question.LogIdentifier,
                authority.EffectiveTimeout,
                DenialWillBeLogged: authority.IsRequired,
                OnBehalf: question.OnBehalf)
            {
                RoleAuthority = authority,
                ClientId = question.ClientId,
                TrustedContext = question.TrustedContext
            };

            using var activity = AuthProxyTelemetry.Start(WellKnownTelemetryNames.RoleAuthorityCallSpan);
            var outcome = await caller.Call(call, cancellationToken);
            var contributed = Contribution(outcome, authority);
            AuthProxyTelemetry.RoleAuthorityCalled(activity, question.ServiceName, authority.Name, authority.IdentityVerification, outcome.Reason, contributed.Count);

            if (authority.IsRequired && !Admits(outcome))
            {
                return RoleAuthorityAnswer.Refused(call.Label, outcome.Reason);
            }

            if (authority.IsRequired)
            {
                verified.Add(Label(question.ServiceName, authority));
            }

            roles.AddRange(contributed);
        }

        var distinct = roles.Distinct(StringComparer.Ordinal).ToArray();
        if (distinct.Length > ServiceRoles.MaximumPerService)
        {
            logger.ServiceRolesLimited(question.ServiceName, ServiceRoles.MaximumPerService, distinct.Length - ServiceRoles.MaximumPerService);
        }

        return RoleAuthorityAnswer.Admitted([.. distinct.Take(ServiceRoles.MaximumPerService)], verified);
    }

    /// <summary>
    /// Gets the label a Required authority is recorded under among the services whose verification is required.
    /// </summary>
    /// <param name="serviceName">The service the authority belongs to.</param>
    /// <param name="authority">The authority.</param>
    /// <returns>The label.</returns>
    internal static string Label(string serviceName, C.RoleAuthority authority) => $"{serviceName}:{authority.Name}";

    static bool Admits(IdentityVerificationOutcome outcome) =>
        outcome.Status == IdentityVerificationStatus.Positive && outcome.Reason != IdentityVerificationReason.ForwardedIdentityNotSigned;

    /// <summary>
    /// Determines which roles an answer contributes.
    /// </summary>
    /// <param name="outcome">What the authority established.</param>
    /// <param name="authority">The authority.</param>
    /// <returns>The contributed roles.</returns>
    /// <remarks>
    /// A positive verdict contributes its roles in both modes. A best-effort authority may also answer roles without a
    /// verdict, the way a bare roles document would; a refusal, a conflicting verdict or a failed call contributes nothing.
    /// </remarks>
    static IReadOnlyList<string> Contribution(IdentityVerificationOutcome outcome, C.RoleAuthority authority) =>
        Admits(outcome) || (!authority.IsRequired && outcome.Reason == IdentityVerificationReason.NoVerdict)
            ? outcome.Roles
            : [];
}
