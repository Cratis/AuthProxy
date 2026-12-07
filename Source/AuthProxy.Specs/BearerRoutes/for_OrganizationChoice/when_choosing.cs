// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.BearerRoutes.Organizations;

namespace Cratis.AuthProxy.BearerRoutes.for_OrganizationChoice;

/// <summary>The organization is the one named, else the default, else the only one; anything else is refused.</summary>
public class when_choosing : Specification
{
    static readonly string[] _several = ["cratis", "KeldaKraft", "theyoorg"];

    static OrganizationChoice Choose(string[] requested, string? defaultOrganization, params string[] organizations) =>
        OrganizationChoice.From(requested, defaultOrganization, organizations);

    [Fact] void should_use_the_named_organization() => Choose(["cratis"], "theyoorg", _several).Organization.ShouldEqual("cratis");
    [Fact] void should_return_the_services_own_spelling() => Choose(["keldakraft"], null, _several).Organization.ShouldEqual("KeldaKraft");
    [Fact] void should_ignore_whitespace_around_the_name() => Choose(["  cratis "], null, _several).Organization.ShouldEqual("cratis");
    [Fact] void should_refuse_an_organization_the_person_does_not_belong_to() => Choose(["other"], "cratis", _several).Refusal.ShouldEqual(OrganizationChoice.NotAMember);
    [Fact] void should_not_fall_back_to_the_default_when_the_named_one_is_refused() => Choose(["other"], "cratis", _several).Chosen.ShouldBeFalse();
    [Fact] void should_use_the_default_when_none_is_named() => Choose([], "theyoorg", _several).Organization.ShouldEqual("theyoorg");
    [Fact] void should_use_the_default_when_the_name_is_blank() => Choose([" "], "theyoorg", _several).Organization.ShouldEqual("theyoorg");
    [Fact] void should_use_the_only_organization_when_there_is_no_default() => Choose([], null, "cratis").Organization.ShouldEqual("cratis");
    [Fact] void should_use_the_only_organization_when_the_default_is_not_one_of_them() => Choose([], "gone", "cratis").Organization.ShouldEqual("cratis");
    [Fact] void should_require_a_choice_when_there_are_several_and_no_default() => Choose([], null, _several).Refusal.ShouldEqual(OrganizationChoice.OrganizationRequired);
    [Fact] void should_refuse_a_person_with_no_organization() => Choose(["cratis"], "cratis").Refusal.ShouldEqual(OrganizationChoice.NoOrganization);
    [Fact] void should_refuse_two_named_organizations() => Choose(["cratis", "theyoorg"], null, _several).Refusal.ShouldEqual(OrganizationChoice.Ambiguous);
}
