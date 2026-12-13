// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents an endpoint that contributes roles to the caller of one service, such as Cratis Identity's
/// access-control endpoint for the product behind the service.
/// </summary>
/// <remarks>
/// A role authority answers the same identity envelope a service's own <c language="text">/.cratis/me</c> answers, and
/// AuthProxy reads its <c language="text">roles</c>. The roles are added to the roles the session already carries — those the
/// identity provider granted, and <c language="text">anonymous</c> and <c language="text">authenticated</c> — and forwarded to that
/// service only, inside <c language="text">x-ms-client-principal</c>. They never reach the readable
/// <c language="text">.cratis-identity</c> cookie.
/// </remarks>
public class RoleAuthority
{
    /// <summary>
    /// The time AuthProxy waits for an authority that states no timeout of its own.
    /// </summary>
    public static readonly TimeSpan DefaultTimeout = Service.DefaultIdentityVerificationTimeout;

    /// <summary>
    /// Gets or sets the name of the authority, unique within its service. It names the authority in logs and telemetry.
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the absolute URL AuthProxy asks, for example
    /// <c language="text">https://identity.example.com/.cratis/access/{product}/me</c>. It must be HTTPS, except for a
    /// loopback address or under the <see cref="DeploymentProfile.LocalDevelopment"/> profile.
    /// </summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets what the authority's answer is worth. Defaults to <see cref="IdentityVerificationMode.BestEffort"/>.
    /// </summary>
    /// <remarks>
    /// <see cref="IdentityVerificationMode.BestEffort"/> only contributes roles: an authority that cannot be reached,
    /// refuses, or answers something unreadable contributes none and the request continues.
    /// <see cref="IdentityVerificationMode.Required"/> makes the answer a decision the same way a Required service's
    /// <c language="text">/.cratis/me</c> is: only an explicit positive verdict admits, and every other outcome refuses
    /// the request.
    /// </remarks>
    public IdentityVerificationMode IdentityVerification { get; set; } = IdentityVerificationMode.BestEffort;

    /// <summary>
    /// Gets or sets how long AuthProxy waits for the authority. Leave unset for <see cref="DefaultTimeout"/>; set to zero
    /// or a negative value to leave the wait unbounded, the same way <see cref="Service.IdentityVerificationTimeout"/> does.
    /// </summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>
    /// Gets or sets how the call to the authority proves the forwarded identity. Leave unset to send the call unsigned.
    /// </summary>
    /// <remarks>
    /// The authority is a different destination from the service, so it never shares the service's signing settings:
    /// whoever holds a key can present an identity to every destination that trusts it.
    /// </remarks>
    public ForwardedIdentitySigning? ForwardedIdentity { get; set; }

    /// <summary>
    /// Gets how long AuthProxy actually waits for the authority; non-positive means unbounded.
    /// </summary>
    public TimeSpan EffectiveTimeout => Timeout ?? DefaultTimeout;

    /// <summary>
    /// Gets a value indicating whether the authority's answer is a decision rather than a contribution.
    /// </summary>
    public bool IsRequired => IdentityVerification == IdentityVerificationMode.Required;
}
