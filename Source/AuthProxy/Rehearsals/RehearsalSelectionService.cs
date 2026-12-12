// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Diagnostics.CodeAnalysis;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Finds the service that confirms rehearsal selections.
/// </summary>
public static class RehearsalSelectionService
{
    /// <summary>
    /// Resolves the confirming service: the one named by <see cref="C.RehearsalSelection.Service"/>, otherwise the
    /// default service, otherwise the only service with a backend.
    /// </summary>
    /// <param name="config">The auth proxy configuration.</param>
    /// <param name="name">The service name.</param>
    /// <param name="service">The service.</param>
    /// <returns><see langword="true"/> when a service with a backend was found; otherwise <see langword="false"/>.</returns>
    public static bool TryResolve(C.AuthProxy config, [NotNullWhen(true)] out string? name, [NotNullWhen(true)] out C.Service? service)
    {
        var configured = config.Rehearsals.Selection.Service;
        var withBackend = config.Services.Where(_ => _.Value.Backend is not null && !string.IsNullOrWhiteSpace(_.Value.Backend.BaseUrl)).ToArray();
        var candidates = !string.IsNullOrWhiteSpace(configured)
            ? withBackend.Where(_ => string.Equals(_.Key, configured, StringComparison.OrdinalIgnoreCase)).ToArray()
            : withBackend.Where(_ => _.Value.Default).ToArray() is { Length: > 0 } defaults ? defaults : withBackend;

        if (candidates.Length != 1)
        {
            name = null;
            service = null;
            return false;
        }

        name = candidates[0].Key;
        service = candidates[0].Value;
        return true;
    }
}
