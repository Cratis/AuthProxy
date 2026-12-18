// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.ForwardedIdentity;

/// <summary>Refuses unusable or cross-application signing settings before serving traffic.</summary>
public sealed class ForwardedIdentitySigningConfigurationValidator : IValidateOptions<C.AuthProxy>
{
    enum Destination
    {
        Service = 0,
        TenantSelection = 1,
        RoleAuthority = 2
    }

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, C.AuthProxy options)
    {
        var failures = new List<string>();
        var signers = new List<Signer>();
        foreach (var (serviceName, service) in options.Services)
        {
            var path = $"{C.AuthProxy.SectionKey}:Services:{serviceName}";
            var address = service.Backend?.StickyRouting?.Enabled == true ? null : AliasAddress(service.Backend?.BaseUrl);
            CheckSigner(service.ForwardedIdentity, path, Destination.Service, address);
        }

        if (TenantSelectionMiddleware.TryGetSelectionOptions(options, out var selection))
        {
            var resolution = options.TenantResolutions.First(resolution => resolution.Strategy == C.TenantSourceIdentifierResolverType.Selection);
            var index = options.TenantResolutions.IndexOf(resolution);
            Uri.TryCreate(selection.TenantsEndpoint, UriKind.Absolute, out var address);
            CheckSigner(selection.ForwardedIdentity, $"{C.AuthProxy.SectionKey}:TenantResolutions:{index}:Options", Destination.TenantSelection, address);
        }

        foreach (var (serviceName, service) in options.Services)
        {
            for (var index = 0; index < service.RoleAuthorities.Count; index++)
            {
                var authority = service.RoleAuthorities[index];
                var path = $"{C.AuthProxy.SectionKey}:Services:{serviceName}:{nameof(C.Service.RoleAuthorities)}:{index}";
                CheckSigner(authority.ForwardedIdentity, path, Destination.RoleAuthority, AliasAddress(authority.Url));
            }
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);

        void CheckSigner(C.ForwardedIdentitySigning? settings, string path, Destination destination, Uri? address)
        {
            if (settings is null) return;
            if (!ForwardedIdentitySigningKey.TryCreate(settings, out var key, out var problem))
            {
                failures.Add($"{path}:{problem}");
                return;
            }

            var signer = new Signer(key!, path, destination, address);
            foreach (var existing in signers)
            {
                var sameMaterial = CryptographicOperations.FixedTimeEquals(existing.Key.Secret.Span, signer.Key.Secret.Span);
                if ((sameMaterial || SharesV2KeyId(existing.Key, signer.Key)) && !IsAlias(existing, signer))
                {
                    failures.Add(sameMaterial && existing.Destination == Destination.Service && destination == Destination.RoleAuthority
                        ? $"{path}:ForwardedIdentity must not reuse the signing secret of a service."
                        : $"{existing.Path}:ForwardedIdentity; {path}:ForwardedIdentity");
                }
            }
            signers.Add(signer);
        }
    }

    static bool SharesV2KeyId(ForwardedIdentitySigningKey first, ForwardedIdentitySigningKey second) =>
        first.Version == "v2" && second.Version == "v2" && string.Equals(first.KeyId, second.KeyId, StringComparison.Ordinal);

    static bool IsAlias(Signer first, Signer second)
    {
        if (first.Address is not { } firstAddress || second.Address is not { } secondAddress ||
            !string.Equals(first.Key.Audience, second.Key.Audience, StringComparison.Ordinal) || !SameOrigin(firstAddress, secondAddress))
        {
            return false;
        }

        // Selection options have no service reference: only the configured backend origin and path scope establish ownership.
        if (first.Destination == Destination.Service && second.Destination == Destination.TenantSelection)
        {
            var path = firstAddress.AbsolutePath.TrimEnd('/');
            return string.Equals(secondAddress.AbsolutePath, path, StringComparison.Ordinal) || secondAddress.AbsolutePath.StartsWith(path + "/", StringComparison.Ordinal);
        }

        // An authority does not borrow trust from a service or tenant selection, even at the same address.
        return first.Destination == second.Destination &&
            string.Equals(first.Key.KeyId, second.Key.KeyId, StringComparison.Ordinal) &&
            string.Equals(firstAddress.AbsolutePath, secondAddress.AbsolutePath, StringComparison.Ordinal);
    }

    static Uri? AliasAddress(string? address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var parsed)) return null;
        if (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps) return null;
        if (!parsed.IsWellFormedOriginalString() || parsed.Query.Length != 0 || parsed.Fragment.Length != 0) return null;
        return parsed;
    }

    static bool SameOrigin(Uri first, Uri second) =>
        string.Equals(first.Scheme, second.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(first.IdnHost, second.IdnHost, StringComparison.OrdinalIgnoreCase) &&
        first.Port == second.Port &&
        string.Equals(first.UserInfo, second.UserInfo, StringComparison.Ordinal);

    sealed record Signer(ForwardedIdentitySigningKey Key, string Path, Destination Destination, Uri? Address);
}
