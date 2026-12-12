// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the rehearsal configuration, bound from <c language="text">Cratis:AuthProxy:Rehearsals</c>.
/// </summary>
/// <remarks>
/// A rehearsal is a stage inside the production deployment, declared by the application. AuthProxy decides only
/// whether one may be selected through it at all (the operator lock) and forwards the one that was confirmed. The
/// application decides who may select which rehearsal.
/// </remarks>
public class Rehearsals
{
    /// <summary>
    /// Gets or sets the rehearsal selection settings.
    /// </summary>
    public RehearsalSelection Selection { get; set; } = new();

    /// <summary>
    /// Gets or sets the client registration mapping: a machine client (the <c language="text">client_id</c> of a client
    /// credentials token AuthProxy issued, or the <c language="text">azp</c> or <c language="text">client_id</c> of a token
    /// presented on a bearer route) to the rehearsal that client always runs in.
    /// </summary>
    /// <remarks>
    /// A rehearsal named by the token itself takes precedence on a bearer route. A client that is not listed runs in
    /// production. A mapping requires <see cref="RehearsalSelection.Enabled"/>.
    /// </remarks>
    public IDictionary<string, string> Clients { get; set; } = new Dictionary<string, string>(StringComparer.Ordinal);
}
