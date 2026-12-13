// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Cratis.AuthProxy.ForwardedIdentity;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Identity;

/// <summary>
/// Refuses role authorities AuthProxy could not ask safely, before any caller is forwarded with roles.
/// </summary>
/// <remarks>
/// A role authority receives the forwarded identity of every caller of its service, and what it answers becomes
/// roles the service trusts. So the address has to be one the deployment means — absolute, without credentials or a
/// fragment, and encrypted unless it is a loopback address or the deployment runs under the local development
/// profile — and the name has to identify one authority, because the name is what logs and telemetry report.
/// <para>
/// Signing settings are checked like a service's own, and an authority may not reuse a service's secret: whoever holds
/// a key can present an identity to every destination that trusts it, so sharing one would let the authority speak
/// for the caller to the service.
/// </para>
/// </remarks>
public sealed class RoleAuthorityConfigurationValidator : IValidateOptions<C.AuthProxy>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, C.AuthProxy options)
    {
        List<string> failures = [];
        var serviceSecrets = options.Services.Values
            .Select(_ => _.ForwardedIdentity)
            .Where(_ => _ is not null)
            .Select(settings => ForwardedIdentitySigningKey.TryCreate(settings!, out var key, out _) ? key : null)
            .Where(_ => _ is not null)
            .Select(_ => _!)
            .ToList();

        foreach (var (serviceName, service) in options.Services)
        {
            var path = $"{C.AuthProxy.SectionKey}:Services:{serviceName}:{nameof(C.Service.RoleAuthorities)}";
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var index = 0; index < service.RoleAuthorities.Count; index++)
            {
                var authority = service.RoleAuthorities[index];
                var authorityPath = $"{path}:{index}";
                ValidateName(authority, authorityPath, names, failures);
                ValidateUrl(authority, authorityPath, options.Profile, failures);
                ValidateSigning(authority, authorityPath, serviceSecrets, failures);
            }
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    static void ValidateName(C.RoleAuthority authority, string path, HashSet<string> names, List<string> failures)
    {
        if (string.IsNullOrWhiteSpace(authority.Name)
            || authority.Name.Length > 64
            || authority.Name.Any(character => !(char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.')))
        {
            failures.Add($"{path}:{nameof(C.RoleAuthority.Name)} must be 1–64 ASCII letters, digits, periods, underscores or hyphens.");
            return;
        }

        if (!names.Add(authority.Name))
        {
            failures.Add($"{path}:{nameof(C.RoleAuthority.Name)} '{authority.Name}' is used by another role authority of the same service.");
        }
    }

    static void ValidateUrl(C.RoleAuthority authority, string path, C.DeploymentProfile profile, List<string> failures)
    {
        if (!Uri.TryCreate(authority.Url, UriKind.Absolute, out var url)
            || (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp)
            || !string.IsNullOrEmpty(url.UserInfo)
            || !string.IsNullOrEmpty(url.Fragment))
        {
            failures.Add($"{path}:{nameof(C.RoleAuthority.Url)} must be an absolute HTTP or HTTPS URL without credentials or a fragment.");
            return;
        }

        if (url.Scheme == Uri.UriSchemeHttp && !url.IsLoopback && profile != C.DeploymentProfile.LocalDevelopment)
        {
            failures.Add($"{path}:{nameof(C.RoleAuthority.Url)} must use HTTPS; HTTP is allowed only for a loopback address or the {nameof(C.DeploymentProfile.LocalDevelopment)} profile.");
        }
    }

    static void ValidateSigning(C.RoleAuthority authority, string path, List<ForwardedIdentitySigningKey> serviceSecrets, List<string> failures)
    {
        if (authority.ForwardedIdentity is not { } settings)
        {
            return;
        }

        if (!ForwardedIdentitySigningKey.TryCreate(settings, out var key, out var problem))
        {
            failures.Add($"{path}:{problem}");
            return;
        }

        if (serviceSecrets.Exists(service => CryptographicOperations.FixedTimeEquals(service.Secret.Span, key!.Secret.Span)))
        {
            failures.Add($"{path}:ForwardedIdentity must not reuse the signing secret of a service.");
        }
    }
}
