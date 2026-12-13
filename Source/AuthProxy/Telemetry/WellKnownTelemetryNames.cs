// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Telemetry;

/// <summary>
/// The names of the activity source, meter, spans, metrics and attributes AuthProxy emits.
/// </summary>
/// <remarks>
/// These names are public API: dashboards and alerts depend on them, so a rename ships both names for one minor
/// release. Every attribute listed here has a small closed set of values (an enumeration written in lowercase
/// snake case); none carries a token, claim value, subject, email, cookie, secret, URL or tenant identifier.
/// </remarks>
public static class WellKnownTelemetryNames
{
    /// <summary>
    /// The instrumentation scope: the name of both the <see cref="System.Diagnostics.ActivitySource"/> and the <see cref="System.Diagnostics.Metrics.Meter"/>.
    /// </summary>
    public const string Scope = "Cratis.AuthProxy";

    /// <summary>
    /// The service name used when <c language="text">OTEL_SERVICE_NAME</c> is not set.
    /// </summary>
    public const string DefaultServiceName = "cratis-authproxy";

    /// <summary>
    /// The span covering the notification of a completed sign-in to the application.
    /// </summary>
    public const string SignInNotifySpan = "cratis.authproxy.sign_in.notify";

    /// <summary>
    /// The span covering the resolution of the identity details of a signed-in caller (<c language="text">/.cratis/me</c>).
    /// </summary>
    public const string IdentityResolveSpan = "cratis.authproxy.identity.resolve";

    /// <summary>
    /// The span covering one call to one of a service's role authorities.
    /// </summary>
    public const string RoleAuthorityCallSpan = "cratis.authproxy.identity.role_authority";

    /// <summary>
    /// The span covering the resolution of the tenant of a request.
    /// </summary>
    public const string TenantResolveSpan = "cratis.authproxy.tenant.resolve";

    /// <summary>
    /// The span covering the exchange of an invitation for a completed sign-in.
    /// </summary>
    public const string InviteExchangeSpan = "cratis.authproxy.invite.exchange";

    /// <summary>
    /// The span covering the validation of the access token presented on a bearer route.
    /// </summary>
    public const string BearerValidateSpan = "cratis.authproxy.bearer.validate";

    /// <summary>
    /// The counter of completed sign-ins, by outcome. Unit <c language="text">{sign_in}</c>.
    /// </summary>
    public const string SignInsMetric = "cratis.authproxy.sign_ins";

    /// <summary>
    /// The counter of identity verifications that refused the caller, by reason. Unit <c language="text">{denial}</c>.
    /// </summary>
    public const string IdentityDenialsMetric = "cratis.authproxy.identity.denials";

    /// <summary>
    /// The counter of identity result-cache lookups, by result. Unit <c language="text">{request}</c>.
    /// </summary>
    public const string IdentityCacheRequestsMetric = "cratis.authproxy.identity.cache.requests";

    /// <summary>
    /// The counter of bearer token validations, by outcome. Unit <c language="text">{validation}</c>.
    /// </summary>
    public const string BearerValidationsMetric = "cratis.authproxy.bearer.validations";

    /// <summary>
    /// The counter of invitation exchanges, by outcome. Unit <c language="text">{exchange}</c>.
    /// </summary>
    public const string InviteExchangesMetric = "cratis.authproxy.invite.exchanges";

    /// <summary>
    /// The counter of requests that could not be forwarded to a service, by error type. Unit <c language="text">{error}</c>.
    /// </summary>
    public const string UpstreamErrorsMetric = "cratis.authproxy.upstream.errors";

    /// <summary>
    /// The counter of changes of the rehearsal selection operator lock, by state and source. Unit <c language="text">{change}</c>.
    /// </summary>
    public const string RehearsalSelectionLockChangesMetric = "cratis.authproxy.rehearsals.selection.lock.changes";

    /// <summary>
    /// The counter of polls of the live rehearsal selection source, by outcome. Unit <c language="text">{poll}</c>.
    /// </summary>
    public const string RehearsalSelectionSourcePollsMetric = "cratis.authproxy.rehearsals.selection.source.polls";

    /// <summary>
    /// The outcome of a sign-in notification: <c language="text">notified</c>, <c language="text">skipped</c> or <c language="text">failed</c>.
    /// </summary>
    public const string SignInOutcomeAttribute = "cratis.authproxy.sign_in.outcome";

    /// <summary>
    /// The outcome of an identity resolution: <c language="text">authorized</c> or <c language="text">denied</c>.
    /// </summary>
    public const string IdentityOutcomeAttribute = "cratis.authproxy.identity.outcome";

    /// <summary>
    /// The bounded reason an identity verification refused the caller, in lowercase snake case.
    /// </summary>
    public const string IdentityDenialReasonAttribute = "cratis.authproxy.identity.denial_reason";

    /// <summary>
    /// The result of an identity result-cache lookup: <c language="text">hit</c> or <c language="text">miss</c>.
    /// </summary>
    public const string IdentityCacheResultAttribute = "cratis.authproxy.identity.cache.result";

    /// <summary>
    /// The configured name of the role authority a call was made to.
    /// </summary>
    public const string RoleAuthorityNameAttribute = "cratis.authproxy.identity.role_authority.name";

    /// <summary>
    /// The configured name of the service whose role authority was called.
    /// </summary>
    public const string RoleAuthorityServiceAttribute = "cratis.authproxy.identity.role_authority.service";

    /// <summary>
    /// What a role authority's answer is worth: <c language="text">required</c> or <c language="text">best_effort</c>.
    /// </summary>
    public const string RoleAuthorityModeAttribute = "cratis.authproxy.identity.role_authority.mode";

    /// <summary>
    /// The bounded reason that explains a role authority's answer, in lowercase snake case (<c language="text">verified</c> when it admitted).
    /// </summary>
    public const string RoleAuthorityOutcomeAttribute = "cratis.authproxy.identity.role_authority.outcome";

    /// <summary>
    /// The number of roles a role authority contributed.
    /// </summary>
    public const string RoleAuthorityRolesAttribute = "cratis.authproxy.identity.role_authority.roles";

    /// <summary>
    /// The outcome of a bearer token validation, in lowercase snake case.
    /// </summary>
    public const string BearerOutcomeAttribute = "cratis.authproxy.bearer.outcome";

    /// <summary>
    /// The outcome of an invitation exchange, in lowercase snake case.
    /// </summary>
    public const string InviteOutcomeAttribute = "cratis.authproxy.invite.outcome";

    /// <summary>
    /// The outcome of a tenant resolution: <c language="text">resolved</c> or <c language="text">unresolved</c>.
    /// </summary>
    public const string TenantOutcomeAttribute = "cratis.authproxy.tenant.outcome";

    /// <summary>
    /// The kind of strategy that resolved the tenant, in lowercase snake case. Never the tenant identifier itself.
    /// </summary>
    public const string TenantStrategyAttribute = "cratis.authproxy.tenant.strategy";

    /// <summary>
    /// The state of the rehearsal selection operator lock after a change: <c language="text">open</c> or <c language="text">closed</c>.
    /// </summary>
    public const string RehearsalSelectionLockStateAttribute = "cratis.authproxy.rehearsals.selection.lock.state";

    /// <summary>
    /// Where the state of the rehearsal selection operator lock comes from: <c language="text">configured</c>,
    /// <c language="text">live</c> or <c language="text">fallback</c>.
    /// </summary>
    public const string RehearsalSelectionLockSourceAttribute = "cratis.authproxy.rehearsals.selection.lock.source";

    /// <summary>
    /// What was done with a poll of the live rehearsal selection source: <c language="text">updated</c>,
    /// <c language="text">not_modified</c>, <c language="text">older_version</c>, <c language="text">malformed</c> or <c language="text">failed</c>.
    /// </summary>
    public const string RehearsalSelectionSourceOutcomeAttribute = "cratis.authproxy.rehearsals.selection.source.outcome";

    /// <summary>
    /// The standard OpenTelemetry attribute for the type of error, here the forwarder error in lowercase snake case.
    /// </summary>
    public const string ErrorTypeAttribute = "error.type";
}
