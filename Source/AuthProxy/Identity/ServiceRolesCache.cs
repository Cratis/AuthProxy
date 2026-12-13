// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Caching.Memory;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Remembers, on the server, the roles each service's role sources added for a caller in a tenant.
/// </summary>
/// <param name="cache">The memory cache the roles are kept in.</param>
/// <remarks>
/// The roles are kept per caller, tenant and service, and never in anything the browser holds: the readable identity
/// cookie is written by the caller as easily as it is read, and the sealed record carries only a digest of them. A
/// set is only served whole — when any one service's entry is gone, the whole set counts as gone, so a missing entry
/// sends the caller back to the role sources rather than forwarding them with fewer roles than they have.
/// </remarks>
internal sealed class ServiceRolesCache(IMemoryCache cache)
{
    /// <summary>
    /// Tries to get the roles remembered for every one of the given services.
    /// </summary>
    /// <param name="caller">The caller and tenant the roles belong to; compared by value.</param>
    /// <param name="services">The services that must all be remembered.</param>
    /// <param name="roles">The remembered roles.</param>
    /// <returns><see langword="true"/> when every service's roles are remembered; otherwise <see langword="false"/>.</returns>
    public bool TryGet(object caller, IReadOnlyCollection<string> services, out ServiceRoles roles)
    {
        roles = ServiceRoles.None;
        List<KeyValuePair<string, IEnumerable<string>>> found = [];
        foreach (var service in services)
        {
            if (!cache.TryGetValue(new Key(caller, service), out IReadOnlyList<string>? remembered) || remembered is null)
            {
                return false;
            }

            found.Add(new(service, remembered));
        }

        roles = ServiceRoles.From(found);
        return true;
    }

    /// <summary>
    /// Remembers the roles of every service in the set.
    /// </summary>
    /// <param name="caller">The caller and tenant the roles belong to; compared by value.</param>
    /// <param name="roles">The roles to remember.</param>
    /// <param name="lifetime">How long to remember them; nothing is remembered for a non-positive lifetime.</param>
    public void Set(object caller, ServiceRoles roles, TimeSpan lifetime)
    {
        if (lifetime <= TimeSpan.Zero)
        {
            return;
        }

        foreach (var service in roles.Services)
        {
            cache.Set(new Key(caller, service), roles.For(service), lifetime);
        }
    }

    /// <summary>
    /// Forgets the roles of the given services.
    /// </summary>
    /// <param name="caller">The caller and tenant the roles belong to; compared by value.</param>
    /// <param name="services">The services to forget.</param>
    public void Remove(object caller, IEnumerable<string> services)
    {
        foreach (var service in services)
        {
            cache.Remove(new Key(caller, service));
        }
    }

    sealed record Key(object Caller, string Service);
}
