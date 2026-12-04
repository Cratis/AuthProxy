// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.given;

/// <summary>
/// Shares one <see cref="AccountHandOffHarness"/> across the account hand-off specs.
/// </summary>
/// <remarks>
/// Serialized, because each case decides which account the one shared identity provider returns.
/// </remarks>
[CollectionDefinition(Name, DisableParallelization = true)]
public class AccountHandOffSpecCollection : ICollectionFixture<AccountHandOffHarness>
{
    /// <summary>The collection name every account hand-off spec joins.</summary>
    public const string Name = "AccountHandOff";
}
