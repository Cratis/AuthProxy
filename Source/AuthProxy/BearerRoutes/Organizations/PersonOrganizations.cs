// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.Organizations;

/// <summary>
/// What a service says about the organizations a person belongs to.
/// </summary>
/// <param name="Default">The person's default organization, when they have one.</param>
/// <param name="Organizations">The identifiers of every organization the person belongs to.</param>
public sealed record PersonOrganizations(string? Default, IReadOnlyList<string> Organizations);
