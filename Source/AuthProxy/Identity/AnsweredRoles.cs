// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Reads the <c language="text">roles</c> an identity envelope names, keeping only values that can travel as roles.
/// </summary>
/// <remarks>
/// The roles end up in <c language="text">x-ms-client-principal</c> on every request the service receives, so they are
/// bounded: a role is a nonempty, trimmed string of printable characters no longer than <see cref="MaximumLength"/>,
/// and one answer contributes at most <see cref="MaximumCount"/> of them. Anything else in the array — a number, an
/// object, a blank or oversized string — is ignored rather than failing the answer, and counted so it can be logged.
/// </remarks>
internal static class AnsweredRoles
{
    /// <summary>The most roles one answer contributes.</summary>
    internal const int MaximumCount = 100;

    /// <summary>The longest role name kept.</summary>
    internal const int MaximumLength = 128;

    /// <summary>
    /// Reads the roles of a parsed identity envelope.
    /// </summary>
    /// <param name="root">The parsed answer.</param>
    /// <param name="ignored">The number of entries that were not kept.</param>
    /// <returns>The roles, distinct and in the order the answer named them.</returns>
    internal static IReadOnlyList<string> Read(JsonElement root, out int ignored)
    {
        ignored = 0;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return [];
        }

        var properties = root.EnumerateObject()
            .Where(property => string.Equals(property.Name, "roles", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (properties.Count != 1 || properties[0].Value.ValueKind != JsonValueKind.Array)
        {
            ignored = properties.Count;
            return [];
        }

        List<string> roles = [];
        foreach (var entry in properties[0].Value.EnumerateArray())
        {
            var role = entry.ValueKind == JsonValueKind.String ? entry.GetString() : null;
            if (role is null || !IsRole(role) || roles.Count >= MaximumCount)
            {
                ignored++;
                continue;
            }

            if (!roles.Contains(role, StringComparer.Ordinal))
            {
                roles.Add(role);
            }
        }

        return roles;
    }

    /// <summary>
    /// Determines whether a value can travel as a role.
    /// </summary>
    /// <param name="role">The value.</param>
    /// <returns><see langword="true"/> when the value is a usable role name.</returns>
    internal static bool IsRole(string role) =>
        role.Length is > 0 and <= MaximumLength
        && !char.IsWhiteSpace(role[0])
        && !char.IsWhiteSpace(role[^1])
        && !role.Any(char.IsControl);
}
