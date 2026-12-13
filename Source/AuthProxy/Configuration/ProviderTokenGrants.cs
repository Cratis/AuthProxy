// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the opt-in back channel on which a service obtains the access token of a signed-in person at an
/// identity provider, for work that runs without a browser request (for example syncing to the provider as the person).
/// </summary>
/// <remarks>
/// Off by default: with no clients the endpoint answers like any other unadmitted request. A token is only ever
/// returned for a provider the calling client is allow-listed for, and only to a client that proves its secret.
/// </remarks>
public class ProviderTokenGrants
{
    /// <summary>
    /// Gets or sets the services allowed to obtain provider tokens.
    /// </summary>
    public IList<ProviderTokenClient> Clients { get; set; } = [];
}
