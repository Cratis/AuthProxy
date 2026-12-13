// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Represents the roles that each service's role sources added for one caller in one tenant, beyond the roles the
/// session already carries.
/// </summary>
/// <remarks>
/// Only services with a role source appear, and a service whose sources named nothing appears with no roles: "asked,
/// and nothing to add" and "not asked" are different facts, and the <see cref="Digest"/> tells them apart. The roles of
/// one service are never forwarded to another.
/// </remarks>
public sealed class ServiceRoles
{
    /// <summary>
    /// The most roles that are added for one service, across all of its sources.
    /// </summary>
    public const int MaximumPerService = 2 * AnsweredRoles.MaximumCount;

    /// <summary>
    /// The <see cref="HttpContext.Items"/> key the roles resolved for the current request are kept under.
    /// </summary>
    internal const string ItemKey = "Cratis.AuthProxy.Identity.ServiceRoles";

    static readonly JsonSerializerOptions _digestOptions = new() { WriteIndented = false };

    readonly SortedDictionary<string, IReadOnlyList<string>> _byService;

    ServiceRoles(SortedDictionary<string, IReadOnlyList<string>> byService)
    {
        _byService = byService;
        Digest = byService.Count == 0 ? null : ComputeDigest(byService);
    }

    /// <summary>
    /// Gets the roles of a deployment that has no role source at all.
    /// </summary>
    public static ServiceRoles None { get; } = new(new SortedDictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal));

    /// <summary>
    /// Gets the services the roles were resolved for.
    /// </summary>
    public IEnumerable<string> Services => _byService.Keys;

    /// <summary>
    /// Gets a stable digest of every service's roles, or <see langword="null"/> when no service has a role source.
    /// </summary>
    /// <remarks>
    /// Sealed into the authorization record, so the record only stands in for a resolution when the roles remembered
    /// on the server are the roles that resolution produced.
    /// </remarks>
    public string? Digest { get; }

    /// <summary>
    /// Creates the roles for a set of services.
    /// </summary>
    /// <param name="byService">The roles each service's sources added.</param>
    /// <returns>The normalized roles: distinct, ordered and bounded per service.</returns>
    public static ServiceRoles From(IEnumerable<KeyValuePair<string, IEnumerable<string>>> byService)
    {
        var normalized = new SortedDictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (var (service, roles) in byService)
        {
            normalized[service] = roles
                .Where(AnsweredRoles.IsRole)
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal)
                .Take(MaximumPerService)
                .ToArray();
        }

        return new(normalized);
    }

    /// <summary>
    /// Gets the roles resolved for the current request's caller for one service.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <param name="service">The service the request is forwarded to.</param>
    /// <returns>The added roles, empty when none were resolved for the service.</returns>
    public static IReadOnlyList<string> For(HttpContext context, string? service) =>
        service is not null && context.Items.TryGetValue(ItemKey, out var item) && item is ServiceRoles roles
            ? roles.For(service)
            : [];

    /// <summary>
    /// Gets the roles added for one service.
    /// </summary>
    /// <param name="service">The service.</param>
    /// <returns>The added roles, empty when the service has none.</returns>
    public IReadOnlyList<string> For(string service) => _byService.TryGetValue(service, out var roles) ? roles : [];

    /// <summary>
    /// Makes these the roles of the current request.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    public void AttachTo(HttpContext context) => context.Items[ItemKey] = this;

    static string ComputeDigest(SortedDictionary<string, IReadOnlyList<string>> byService)
    {
        var canonical = JsonSerializer.SerializeToUtf8Bytes(byService, _digestOptions);
        return Convert.ToBase64String(SHA256.HashData(canonical)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
