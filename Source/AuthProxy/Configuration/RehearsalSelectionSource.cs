// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the live source of the operator lock, bound from
/// <c language="text">Cratis:AuthProxy:Rehearsals:Selection:Source</c>.
/// </summary>
/// <remarks>
/// AuthProxy polls <see cref="Url"/> and expects <c language="text">200 application/json {"enabled": true|false, "version": &lt;int64&gt;}</c>,
/// honoring <c language="text">ETag</c> and <c language="text">304</c>. A fresh live value wins over
/// <see cref="RehearsalSelection.Enabled"/>. When the source cannot be reached, the last live value is kept until
/// <see cref="MaxStaleness"/> has passed, then the configured value applies again. A response with a lower version than
/// the last one seen is ignored. Readiness does not depend on the source.
/// </remarks>
public class RehearsalSelectionSource
{
    /// <summary>
    /// The shortest credential accepted.
    /// </summary>
    public const int MinimumCredentialLength = 32;

    /// <summary>
    /// The longest credential accepted.
    /// </summary>
    public const int MaximumCredentialLength = 4096;

    /// <summary>
    /// The default interval between two polls.
    /// </summary>
    public static readonly TimeSpan DefaultRefreshInterval = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The default time the last live value is kept while the source cannot be reached.
    /// </summary>
    public static readonly TimeSpan DefaultMaxStaleness = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Gets or sets the absolute URL AuthProxy polls. It must use HTTPS; HTTP is allowed only in the
    /// <see cref="DeploymentProfile.LocalDevelopment"/> profile.
    /// </summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the bearer secret sent as <c language="text">Authorization: Bearer &lt;credential&gt;</c>, at least
    /// <see cref="MinimumCredentialLength"/> characters. It identifies the environment to the source.
    /// </summary>
    public string Credential { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the interval between two polls. Each wait varies by up to a tenth either way, so replicas do not
    /// poll in step.
    /// </summary>
    public TimeSpan RefreshInterval { get; set; } = DefaultRefreshInterval;

    /// <summary>
    /// Gets or sets how long the last live value is kept after the source was last reached, before the configured
    /// value applies again.
    /// </summary>
    public TimeSpan MaxStaleness { get; set; } = DefaultMaxStaleness;
}
