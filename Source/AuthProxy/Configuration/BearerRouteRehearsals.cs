// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents how a bearer route finds the rehearsal a machine or delegated client runs in. A client never chooses it
/// with a header: it comes from the credential, or from the operator's client registration, or it is production.
/// </summary>
/// <remarks>
/// The token decides first: a <see cref="ClaimType"/> claim, or a scope or role of the form
/// <see cref="ScopePrefix"/><c language="text">&lt;Name&gt;</c> (for example <c language="text">rehearsal:Staging</c>), as an
/// identity provider grants it to a delegated client. Otherwise the client registration of the token's client in
/// <see cref="Rehearsals.Clients"/> decides. Otherwise the request runs in production. Rehearsals only apply while
/// <see cref="RehearsalSelection.Enabled"/> is on.
/// </remarks>
public class BearerRouteRehearsals
{
    /// <summary>
    /// The default claim that names the rehearsal directly.
    /// </summary>
    public const string DefaultClaimType = "rehearsal";

    /// <summary>
    /// The default prefix of a scope or role value that names a rehearsal.
    /// </summary>
    public const string DefaultScopePrefix = "rehearsal:";

    /// <summary>
    /// Gets or sets the claim whose value names the rehearsal. Leave empty to recognize none.
    /// </summary>
    public string ClaimType { get; set; } = DefaultClaimType;

    /// <summary>
    /// Gets or sets the prefix of a scope or role value naming a rehearsal. Leave empty to recognize none.
    /// </summary>
    public string ScopePrefix { get; set; } = DefaultScopePrefix;
}
