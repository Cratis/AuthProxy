// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Refuses a rehearsal configuration that could not be honored: an open lock without a service that can confirm a
/// selection under a proof covering the rehearsal, or a client registration that names no rehearsal or that the closed
/// lock would silently ignore, or a live source of the lock that is unsafe or cannot be polled sensibly.
/// </summary>
/// <remarks>
/// The checks that depend on the lock read the configuration, not the live value: the lock may be opened when
/// <see cref="C.RehearsalSelection.Enabled"/> is set or when a <see cref="C.RehearsalSelection.Source"/> is configured,
/// because the source can open it at any time.
/// </remarks>
public sealed class RehearsalConfigurationValidator : IValidateOptions<C.AuthProxy>
{
    const string Section = $"{C.AuthProxy.SectionKey}:Rehearsals";

    static readonly TimeSpan _minimumRefreshInterval = TimeSpan.FromSeconds(5);
    static readonly TimeSpan _maximumRefreshInterval = TimeSpan.FromHours(1);
    static readonly TimeSpan _maximumStaleness = TimeSpan.FromDays(1);

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, C.AuthProxy options)
    {
        List<string> failures = [];
        var rehearsals = options.Rehearsals;
        var source = rehearsals.Selection.Source;
        var mayOpen = rehearsals.Selection.Enabled || source is not null;
        if (source is not null)
        {
            ValidateSource(source, options.Profile, failures);
        }

        if (mayOpen)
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

        if (rehearsals.Clients.Count > 0 && !mayOpen)
        {
            failures.Add($"{Section}:Clients requires {Section}:Selection:Enabled or {Section}:Selection:Source; while the lock is closed every client runs in production.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    static void ValidateSource(C.RehearsalSelectionSource source, C.DeploymentProfile profile, List<string> failures)
    {
        const string Source = $"{Section}:Selection:Source";
        if (!Uri.TryCreate(source.Url, UriKind.Absolute, out var url)
            || url.UserInfo.Length > 0
            || url.Fragment.Length > 0
            || (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp))
        {
            failures.Add($"{Source}:Url must be an absolute HTTPS URL without user information or fragment.");
        }
        else if (url.Scheme == Uri.UriSchemeHttp && profile != C.DeploymentProfile.LocalDevelopment)
        {
            failures.Add($"{Source}:Url must use HTTPS; HTTP is allowed only in the LocalDevelopment profile.");
        }

        if (source.Credential.Length < C.RehearsalSelectionSource.MinimumCredentialLength
            || source.Credential.Length > C.RehearsalSelectionSource.MaximumCredentialLength
            || source.Credential.Any(character => char.IsWhiteSpace(character) || char.IsControl(character) || character > '~'))
        {
            failures.Add($"{Source}:Credential must be {C.RehearsalSelectionSource.MinimumCredentialLength} to {C.RehearsalSelectionSource.MaximumCredentialLength} visible ASCII characters.");
        }

        if (source.RefreshInterval < _minimumRefreshInterval || source.RefreshInterval > _maximumRefreshInterval)
        {
            failures.Add($"{Source}:RefreshInterval must be between {_minimumRefreshInterval} and {_maximumRefreshInterval}.");
        }

        if (source.MaxStaleness <= source.RefreshInterval || source.MaxStaleness > _maximumStaleness)
        {
            failures.Add($"{Source}:MaxStaleness must be longer than RefreshInterval and at most {_maximumStaleness}.");
        }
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
