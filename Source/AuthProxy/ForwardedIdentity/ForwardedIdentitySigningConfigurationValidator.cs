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
        var validation = new SignerValidation();
        ValidateServices(options, validation);
        ValidateTenantSelection(options, validation);
        ValidateRoleAuthorities(options, validation);
        return validation.Result;
    }

    static void ValidateServices(C.AuthProxy options, SignerValidation validation)
    {
        foreach (var (serviceName, service) in options.Services)
        {
            var path = $"{C.AuthProxy.SectionKey}:Services:{serviceName}";
            validation.CheckSigner(service.ForwardedIdentity, path, Destination.Service, BackendAliasAddress(service.Backend), AliasAddress(service.Backend?.BaseUrl));
        }
    }

    static void ValidateTenantSelection(C.AuthProxy options, SignerValidation validation)
    {
        if (!TenantSelectionMiddleware.TryGetSelectionOptions(options, out var selection)) return;
        var resolution = options.TenantResolutions.First(resolution => resolution.Strategy == C.TenantSourceIdentifierResolverType.Selection);
        var index = options.TenantResolutions.IndexOf(resolution);
        var path = $"{C.AuthProxy.SectionKey}:TenantResolutions:{index}:Options";
        Uri.TryCreate(selection.TenantsEndpoint, UriKind.Absolute, out var address);
        validation.CheckSigner(selection.ForwardedIdentity, path, Destination.TenantSelection, address);
    }

    static void ValidateRoleAuthorities(C.AuthProxy options, SignerValidation validation)
    {
        foreach (var (serviceName, service) in options.Services)
        {
            for (var index = 0; index < service.RoleAuthorities.Count; index++)
            {
                var authority = service.RoleAuthorities[index];
                var path = $"{C.AuthProxy.SectionKey}:Services:{serviceName}:{nameof(C.Service.RoleAuthorities)}:{index}";
                validation.CheckSigner(authority.ForwardedIdentity, path, Destination.RoleAuthority, AliasAddress(authority.Url));
            }
        }
    }

    static void CheckReuse(Signer existing, Signer signer, List<string> failures)
    {
        var sameMaterial = CryptographicOperations.FixedTimeEquals(existing.Key.Secret.Span, signer.Key.Secret.Span);
        if (!sameMaterial && !SharesV2KeyId(existing.Key, signer.Key)) return;
        if (IsAlias(existing, signer)) return;

        failures.Add(sameMaterial && existing.Destination == Destination.Service && signer.Destination == Destination.RoleAuthority
            ? $"{signer.Path}:ForwardedIdentity must not reuse the signing secret of a service."
            : $"{existing.Path}:ForwardedIdentity; {signer.Path}:ForwardedIdentity");
    }

    static bool SharesV2KeyId(ForwardedIdentitySigningKey first, ForwardedIdentitySigningKey second) =>
        first.Version == "v2" && second.Version == "v2" && string.Equals(first.KeyId, second.KeyId, StringComparison.Ordinal);

    static bool IsAlias(Signer first, Signer second)
    {
        if (!string.Equals(first.Key.Audience, second.Key.Audience, StringComparison.Ordinal)) return false;

        if (first.Destination == Destination.Service && second.Destination == Destination.TenantSelection)
        {
            // The tenant list is called at its own URL, never on a discovered replica, and a sticky backend keeps its BaseUrl's
            // host as the TLS target of every replica. So the backend's BaseUrl owns a tenant list under it even with sticky routing.
            return first.Backend is { } backend && second.Address is { } endpoint && SameOrigin(backend, endpoint) && IsOwnBackend(backend, endpoint);
        }

        if (first.Address is not { } firstAddress || second.Address is not { } secondAddress) return false;
        if (!SameOrigin(firstAddress, secondAddress)) return false;

        return SameDestination(first, second) && string.Equals(firstAddress.AbsolutePath, secondAddress.AbsolutePath, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks that two signers are the same kind of destination with the same key id. An authority does not borrow trust
    /// from a service or tenant selection, even at the same address.
    /// </summary>
    /// <param name="first">The signer registered first.</param>
    /// <param name="second">The signer being checked.</param>
    /// <returns><see langword="true"/> when both are the same kind of destination with the same key id.</returns>
    static bool SameDestination(Signer first, Signer second) =>
        first.Destination == second.Destination && string.Equals(first.Key.KeyId, second.Key.KeyId, StringComparison.Ordinal);

    static bool IsOwnBackend(Uri backend, Uri endpoint)
    {
        // Selection options have no service reference: only the configured backend origin and path scope establish ownership.
        var path = backend.AbsolutePath.TrimEnd('/');
        return string.Equals(endpoint.AbsolutePath, path, StringComparison.Ordinal) || endpoint.AbsolutePath.StartsWith(path + "/", StringComparison.Ordinal);
    }

    static Uri? BackendAliasAddress(C.ServiceEndpoint? backend)
    {
        // DNS-discovered replicas do not identify a single destination that can establish alias ownership.
        if (backend?.StickyRouting?.Enabled == true) return null;
        return AliasAddress(backend?.BaseUrl);
    }

    static Uri? AliasAddress(string? address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var parsed)) return null;
        if (!IsHttp(parsed) || !IsPlainAddress(parsed)) return null;
        return parsed;
    }

    static bool IsHttp(Uri uri) => uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps;

    static bool IsPlainAddress(Uri uri) => uri.IsWellFormedOriginalString() && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    static bool SameOrigin(Uri first, Uri second) =>
        string.Equals(first.Scheme, second.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(first.IdnHost, second.IdnHost, StringComparison.OrdinalIgnoreCase) &&
        first.Port == second.Port &&
        string.Equals(first.UserInfo, second.UserInfo, StringComparison.Ordinal);

    sealed record Signer(ForwardedIdentitySigningKey Key, string Path, Destination Destination, Uri? Address, Uri? Backend);

    sealed class SignerValidation
    {
        readonly List<Signer> _signers = [];
        readonly List<string> _failures = [];

        public ValidateOptionsResult Result => _failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(_failures);

        public void CheckSigner(C.ForwardedIdentitySigning? settings, string path, Destination destination, Uri? address, Uri? backend = null)
        {
            if (settings is null) return;
            if (!ForwardedIdentitySigningKey.TryCreate(settings, out var key, out var problem))
            {
                _failures.Add($"{path}:{problem}");
                return;
            }

            var signer = new Signer(key!, path, destination, address, backend);
            foreach (var existing in _signers)
            {
                CheckReuse(existing, signer, _failures);
            }
            _signers.Add(signer);
        }
    }
}
