// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.BearerRoutes;

/// <summary>
/// Holds one issuer's synchronized last-good metadata and retrieval deadlines.
/// </summary>
internal sealed class BearerIssuerMetadataCache : IDisposable
{
    const int MaximumWarnedKeyIds = 256;

    readonly HashSet<string?> _warnedKeyIds = new(StringComparer.Ordinal);
    IReadOnlyCollection<SecurityKey>? _signingKeys;
    string? _warnedKeyOrigin;

    /// <summary>
    /// Gets the gate serializing retrievals and deadline access.
    /// </summary>
    internal SemaphoreSlim Gate { get; } = new(1, 1);

    /// <summary>
    /// Gets or sets the last signing keys retrieved under this issuer's metadata policy.
    /// </summary>
    internal IReadOnlyCollection<SecurityKey>? SigningKeys
    {
        get => Volatile.Read(ref _signingKeys);
        set => Volatile.Write(ref _signingKeys, value);
    }

    /// <summary>
    /// Gets or sets the next periodic retrieval deadline.
    /// </summary>
    internal DateTimeOffset AutomaticRefreshAfter { get; set; }

    /// <summary>
    /// Gets or sets the next allowed unknown-key refresh deadline.
    /// </summary>
    internal DateTimeOffset RequestedRefreshAfter { get; set; }

    /// <summary>
    /// Gets or sets the next attempt after a failed retrieval.
    /// </summary>
    internal DateTimeOffset RetryAfter { get; set; }

    /// <summary>
    /// Gets or sets the background retrieval to join before disposing its gate.
    /// </summary>
    internal Task? BackgroundRefresh { get; set; }

    /// <inheritdoc/>
    public void Dispose()
    {
        BackgroundRefresh?.GetAwaiter().GetResult();
        Gate.Dispose();
    }

    /// <summary>
    /// Records a key warning without retaining an unbounded set of issuer-supplied IDs. Called under <see cref="Gate"/>.
    /// </summary>
    /// <param name="keyId">The display ID of the signing key.</param>
    /// <returns>Whether to warn about the key.</returns>
    internal bool ShouldWarnAboutSigningKey(string? keyId) => _warnedKeyIds.Count < MaximumWarnedKeyIds && _warnedKeyIds.Add(keyId);

    /// <summary>
    /// Records the most recently reported out-of-policy origin. Called only while holding <see cref="Gate"/>.
    /// </summary>
    /// <param name="origin">The out-of-policy origin.</param>
    /// <returns>Whether the origin differs from the last one reported.</returns>
    internal bool ShouldWarnAboutKeyOrigin(string origin)
    {
        if (string.Equals(_warnedKeyOrigin, origin, StringComparison.Ordinal))
        {
            return false;
        }

        _warnedKeyOrigin = origin;
        return true;
    }
}
