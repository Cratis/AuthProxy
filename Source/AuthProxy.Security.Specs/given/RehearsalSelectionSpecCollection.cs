// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Security.given;

/// <summary>Shares the signed deployment with rehearsal selection open.</summary>
[CollectionDefinition(Name)]
public class RehearsalSelectionSpecCollection : ICollectionFixture<RehearsalSelectionHarness>
{
    /// <summary>The collection name.</summary>
    public const string Name = "Rehearsal selection";
}
