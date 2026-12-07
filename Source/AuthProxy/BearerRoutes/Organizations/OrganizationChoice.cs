// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.BearerRoutes.Organizations;

/// <summary>
/// The outcome of choosing the organization a request works in.
/// </summary>
/// <param name="Organization">The chosen organization, exactly as the service spells it, or <see langword="null"/> when refused.</param>
/// <param name="Refusal">The constant error code of the refusal, or <see langword="null"/> when an organization was chosen.</param>
public sealed record OrganizationChoice(string? Organization, string? Refusal)
{
    /// <summary>The person belongs to no organization.</summary>
    public const string NoOrganization = "no_organization";

    /// <summary>The request named an organization the person does not belong to, or one that does not exist.</summary>
    public const string NotAMember = "not_a_member";

    /// <summary>The request named no organization and there is no single one to use.</summary>
    public const string OrganizationRequired = "organization_required";

    /// <summary>The request named more than one organization.</summary>
    public const string Ambiguous = "invalid_request";

    /// <summary>Gets whether an organization was chosen.</summary>
    public bool Chosen => Organization is not null;

    /// <summary>
    /// Chooses the organization: the named one, else the person's default, else their only one.
    /// </summary>
    /// <param name="requested">The values of the request's organization header.</param>
    /// <param name="defaultOrganization">The person's default organization, when they have one.</param>
    /// <param name="organizations">The identifiers of every organization the person belongs to.</param>
    /// <returns>The choice.</returns>
    /// <remarks>Identifiers are compared ignoring case, and the service's own spelling is what is returned.</remarks>
    public static OrganizationChoice From(IReadOnlyList<string> requested, string? defaultOrganization, IReadOnlyList<string> organizations)
    {
        if (organizations.Count == 0)
        {
            return new(null, NoOrganization);
        }

        if (requested.Count > 1)
        {
            return new(null, Ambiguous);
        }

        if (requested.Count == 1 && !string.IsNullOrWhiteSpace(requested[0]))
        {
            return Find(requested[0].Trim(), organizations) is { } named ? new(named, null) : new(null, NotAMember);
        }

        if (!string.IsNullOrWhiteSpace(defaultOrganization) && Find(defaultOrganization, organizations) is { } preferred)
        {
            return new(preferred, null);
        }

        return organizations.Count == 1 ? new(organizations[0], null) : new(null, OrganizationRequired);
    }

    static string? Find(string id, IReadOnlyList<string> organizations) =>
        organizations.FirstOrDefault(_ => string.Equals(_, id, StringComparison.OrdinalIgnoreCase));
}
