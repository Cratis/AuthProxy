// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Refuses a rehearsal configuration that could not be honored: an open lock without a service that can confirm a
/// selection under a proof covering the rehearsal, or a client registration that names no rehearsal or that the closed
/// lock would silently ignore.
/// </summary>
public sealed class RehearsalConfigurationValidator : IValidateOptions<C.AuthProxy>
{
    const string Section = $"{C.AuthProxy.SectionKey}:Rehearsals";

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, C.AuthProxy options)
    {
        List<string> failures = [];
        var rehearsals = options.Rehearsals;
        if (rehearsals.Selection.Enabled)
        {
            ValidateConfirmingService(options, failures);
        }

        foreach (var (client, rehearsal) in rehearsals.Clients)
        {
            if (!RehearsalName.IsValid(rehearsal))
            {
                failures.Add($"{Section}:Clients:{client} must name a rehearsal: a letter followed by up to 31 letters, digits or hyphens, and not Production or Main.");
            }
        }

        if (rehearsals.Clients.Count > 0 && !rehearsals.Selection.Enabled)
        {
            failures.Add($"{Section}:Clients requires {Section}:Selection:Enabled; while the lock is closed every client runs in production.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    static void ValidateConfirmingService(C.AuthProxy options, List<string> failures)
    {
        if (!RehearsalSelectionService.TryResolve(options, out var serviceName, out var service))
        {
            failures.Add($"{Section}:Selection:Service must name a service with a backend, or exactly one default service with a backend must exist, to confirm rehearsal selections.");
            return;
        }

        if (!RehearsalHeaders.AreForwardedTo(service))
        {
            failures.Add($"{C.AuthProxy.SectionKey}:Services:{serviceName}:ForwardedIdentity must be configured with the HMAC proof (Version v1) to confirm and forward rehearsals; only its v3 extension covers them.");
        }
    }
}
