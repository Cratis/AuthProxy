// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Identity.for_AnsweredRoles.when_reading_roles;

/// <summary>
/// Anything in <c language="text">roles</c> that cannot travel as a role is left out — not a string, blank, padded,
/// oversized or carrying control characters — and the rest is kept once each, in the order it was named.
/// </summary>
public class and_the_answer_mixes_usable_and_unusable_entries : Specification
{
    static readonly string _oversized = new('x', AnsweredRoles.MaximumLength + 1);

    IReadOnlyList<string> _roles;
    int _ignored;

    void Because() => _roles = AnsweredRoles.Read(
        JsonElement.Parse($$"""{"Roles":["Maintainer",42,null,{"name":"x"},"","  ","padded ","line\nbreak","{{_oversized}}","Reader","Maintainer"]}"""),
        out _ignored);

    [Fact] void should_keep_the_usable_roles_once_in_order() => _roles.ShouldContainOnly(["Maintainer", "Reader"]);
    [Fact] void should_count_every_entry_left_out() => _ignored.ShouldEqual(8);
}
