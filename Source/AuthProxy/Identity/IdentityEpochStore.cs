// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;

namespace Cratis.AuthProxy.Identity;

/// <summary>Stores the current generation of remembered identity answers for each account, across tenants and replicas.</summary>
/// <param name="cache">The distributed cache shared by the replicas.</param>
/// <param name="memory">Local memory used only to remember failed rotations until they can be retried.</param>
/// <param name="logger">The logger.</param>
internal sealed class IdentityEpochStore(IDistributedCache cache, IMemoryCache memory, ILogger logger)
{
    static readonly TimeSpan _lifetime = TimeSpan.FromDays(1);
    static readonly DistributedCacheEntryOptions _expiration = new() { AbsoluteExpirationRelativeToNow = _lifetime };

    /// <summary>
    /// Gets the epoch once for a resolution. A missing entry starts a new epoch, never one whose answers may still be remembered.
    /// </summary>
    /// <param name="account">The account being resolved.</param>
    /// <param name="cancellationToken">Cancellation for the cache operation.</param>
    /// <returns>The epoch, or <see langword="null"/> if no epoch could be established.</returns>
    public async Task<Snapshot?> Read(IdentityAccountBinding account, CancellationToken cancellationToken)
    {
        var key = DistributedKey(account);
        memory.TryGetValue(PendingKey(account), out PendingRotation? pending);
        try
        {
            if (pending is not { Needed: true })
            {
                var existing = await cache.GetStringAsync(key, cancellationToken);
                if (Guid.TryParseExact(existing, "N", out _))
                {
                    return new(existing);
                }
            }

            var epoch = NewEpoch();
            await cache.SetStringAsync(key, epoch, _expiration, cancellationToken);
            if (pending is not null) pending.Needed = false;
            return new(epoch);
        }
        catch (Exception)
        {
            logger.IdentityEpochCacheUnavailable("resolve");
            return null;
        }
    }

    /// <summary>Invalidates every tenant's remembered answers for the account.</summary>
    /// <param name="account">The account whose answers have changed.</param>
    public void Rotate(IdentityAccountBinding account)
    {
        try
        {
            cache.SetString(DistributedKey(account), NewEpoch(), _expiration);
        }
        catch (Exception)
        {
            // Do not trust the old epoch on this replica just because a subsequent read succeeds.
            memory.Set(PendingKey(account), new PendingRotation(), _lifetime);
            logger.IdentityEpochCacheUnavailable("rotate");
        }
    }

    static string NewEpoch() => Guid.NewGuid().ToString("N");

    static IdentityAccountTenantKey PendingKey(IdentityAccountBinding account) => IdentityAccountTenantKey.Create("PendingIdentityEpoch", account, string.Empty);

    static string DistributedKey(IdentityAccountBinding account)
    {
        // Hash an unambiguous tuple so cache infrastructure cannot see provider-issued account identifiers.
        var binding = JsonSerializer.SerializeToUtf8Bytes<string[]>([account.Kind, account.ProviderKey, account.Issuer, account.Subject]);
        return $"Cratis:AuthProxy:IdentityEpoch:v1:{Convert.ToHexString(SHA256.HashData(binding))}";
    }

    /// <summary>The request's known epoch, used to bind the sealed authorization to the same generation as in-memory answers.</summary>
    /// <param name="Value">The epoch read from, or written to, the distributed cache.</param>
    internal sealed record Snapshot(string Value);

    sealed class PendingRotation
    {
        public volatile bool Needed = true;
    }
}
