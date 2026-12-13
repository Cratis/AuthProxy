// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire;

public static partial class AuthProxyExtensions
{
    /// <summary>
    /// Adds a role authority to a named service: an endpoint AuthProxy asks, after the service's own
    /// <c language="text">/.cratis/me</c>, which roles the caller has, such as Cratis Identity's
    /// <c language="text">/.cratis/access/{product}/me</c>.
    /// </summary>
    /// <typeparam name="T">The resource type (must support environment variables).</typeparam>
    /// <param name="builder">The resource builder.</param>
    /// <param name="serviceName">The service key used in the AuthProxy <c language="text">Services</c> configuration (e.g. <c language="text">"main"</c>).</param>
    /// <param name="name">The authority's name, unique within the service; it names the authority in logs and telemetry.</param>
    /// <param name="url">The absolute URL AuthProxy asks. HTTPS, except for a loopback address or local development.</param>
    /// <param name="mode">
    /// What the answer is worth. <see cref="IdentityVerificationMode.BestEffort"/> — the default — only contributes roles;
    /// <see cref="IdentityVerificationMode.Required"/> refuses the caller unless the authority answers an explicit positive.
    /// </param>
    /// <param name="timeout">How long to wait for the answer. Defaults to AuthProxy's own default of ten seconds; pass a non-positive value to leave the wait unbounded.</param>
    /// <returns>The same <see cref="IResourceBuilder{T}"/> for chaining.</returns>
    /// <remarks>
    /// Authorities are asked in the order they are added. The roles they answer are added to the session's own roles
    /// and forwarded to this service only, for browser sessions and for the service's bearer routes alike.
    /// </remarks>
    public static IResourceBuilder<T> WithRoleAuthority<T>(
        this IResourceBuilder<T> builder,
        string serviceName,
        string name,
        string url,
        IdentityVerificationMode mode = IdentityVerificationMode.BestEffort,
        TimeSpan? timeout = null)
        where T : IResourceWithEnvironment
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        var prefix = AddRoleAuthority(builder, serviceName, name, mode, timeout);
        return builder.WithEnvironment($"{prefix}__Url", url);
    }

    /// <summary>
    /// Adds a role authority served by a resource of the application model to a named service.
    /// </summary>
    /// <typeparam name="T">The resource type (must support environment variables).</typeparam>
    /// <param name="builder">The resource builder.</param>
    /// <param name="serviceName">The service key used in the AuthProxy <c language="text">Services</c> configuration (e.g. <c language="text">"main"</c>).</param>
    /// <param name="name">The authority's name, unique within the service; it names the authority in logs and telemetry.</param>
    /// <param name="authority">The resource that serves the authority, such as a Cratis Identity host.</param>
    /// <param name="path">The path of the authority on that resource, for example <c language="text">"/.cratis/access/{product}/me"</c>.</param>
    /// <param name="mode">What the answer is worth; see <see cref="WithRoleAuthority{T}(IResourceBuilder{T}, string, string, string, IdentityVerificationMode, TimeSpan?)"/>.</param>
    /// <param name="endpointName">The endpoint of the resource to use. Defaults to <c language="text">"http"</c>.</param>
    /// <param name="timeout">How long to wait for the answer. Defaults to AuthProxy's own default of ten seconds.</param>
    /// <returns>The same <see cref="IResourceBuilder{T}"/> for chaining.</returns>
    /// <remarks>
    /// An endpoint of the application model is usually plain HTTP between containers, which AuthProxy only accepts for an
    /// authority under its LocalDevelopment profile, so run mode selects that profile the same way
    /// <c language="text">WithSignedForwardingTo</c> does. Publishing leaves the profile alone, and the authority must then be
    /// reached over HTTPS.
    /// </remarks>
    public static IResourceBuilder<T> WithRoleAuthority<T>(
        this IResourceBuilder<T> builder,
        string serviceName,
        string name,
        IResourceBuilder<IResourceWithEndpoints> authority,
        string path,
        IdentityVerificationMode mode = IdentityVerificationMode.BestEffort,
        string endpointName = "http",
        TimeSpan? timeout = null)
        where T : IResourceWithEnvironment
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var prefix = AddRoleAuthority(builder, serviceName, name, mode, timeout);
        if (builder.ApplicationBuilder.ExecutionContext.IsRunMode)
        {
            builder.WithEnvironment($"{ConfigPrefix}__Profile", "LocalDevelopment");
        }

        return WithEndpointUrl(builder, $"{prefix}__Url", authority, endpointName, path.StartsWith('/') ? path : $"/{path}");
    }

    static string AddRoleAuthority<T>(
        IResourceBuilder<T> builder,
        string serviceName,
        string name,
        IdentityVerificationMode mode,
        TimeSpan? timeout)
        where T : IResourceWithEnvironment
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);

        var counts = GetOrCreateAnnotation(builder.Resource).ServiceRoleAuthorityCounts;
        counts.TryGetValue(serviceName, out var index);
        counts[serviceName] = index + 1;

        var prefix = $"{ConfigPrefix}__Services__{serviceName}__RoleAuthorities__{index}";
        builder.WithEnvironment($"{prefix}__Name", name);
        builder.WithEnvironment($"{prefix}__IdentityVerification", mode.ToString());
        if (timeout.HasValue)
        {
            builder.WithEnvironment($"{prefix}__Timeout", timeout.Value.ToString("c", CultureInfo.InvariantCulture));
        }

        return prefix;
    }
}
