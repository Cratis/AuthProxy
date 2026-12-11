// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire;

public static partial class AuthProxyExtensions
{
    /// <summary>
    /// Opens the operator lock for rehearsal selection: signed-in users may select a rehearsal and set availability
    /// overrides, each confirmed by the application before AuthProxy forwards it.
    /// </summary>
    /// <typeparam name="T">The resource type (must support environment variables).</typeparam>
    /// <param name="builder">The resource builder.</param>
    /// <param name="serviceName">
    /// The service whose backend confirms a selection at <c language="text">/.cratis/rehearsals/selectable</c>. Leave empty to
    /// use the default service, or the only service with a backend. That service must sign forwarded identity with the
    /// HMAC proof, for example through <c language="text">WithForwardedIdentitySigning</c>.
    /// </param>
    /// <returns>The same <see cref="IResourceBuilder{T}"/> for chaining.</returns>
    /// <remarks>
    /// Rehearsal selection is closed unless this is called. The application's own switching setting is the second lock;
    /// both must be open.
    /// </remarks>
    public static IResourceBuilder<T> WithRehearsalSelection<T>(
        this IResourceBuilder<T> builder,
        string serviceName = "")
        where T : IResourceWithEnvironment
    {
        const string prefix = $"{ConfigPrefix}__Rehearsals__Selection";
        builder.WithEnvironment($"{prefix}__Enabled", bool.TrueString);
        if (!string.IsNullOrWhiteSpace(serviceName))
        {
            builder.WithEnvironment($"{prefix}__Service", serviceName);
        }

        return builder;
    }

    /// <summary>
    /// Registers a machine client that always runs in one rehearsal, unless its token names another.
    /// </summary>
    /// <typeparam name="T">The resource type (must support environment variables).</typeparam>
    /// <param name="builder">The resource builder.</param>
    /// <param name="clientId">The client: the <c language="text">client_id</c>, or the <c language="text">azp</c> of a token presented on a bearer route.</param>
    /// <param name="rehearsal">The rehearsal the client runs in.</param>
    /// <returns>The same <see cref="IResourceBuilder{T}"/> for chaining.</returns>
    /// <remarks>Requires <see cref="WithRehearsalSelection{T}"/>; AuthProxy refuses to start otherwise.</remarks>
    public static IResourceBuilder<T> WithRehearsalClient<T>(
        this IResourceBuilder<T> builder,
        string clientId,
        string rehearsal)
        where T : IResourceWithEnvironment
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(rehearsal);
        return builder.WithEnvironment($"{ConfigPrefix}__Rehearsals__Clients__{clientId}", rehearsal);
    }
}
