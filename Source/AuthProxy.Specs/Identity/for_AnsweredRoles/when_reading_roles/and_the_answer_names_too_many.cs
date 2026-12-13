// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Identity.for_AnsweredRoles.when_reading_roles;

/// <summary>
/// One answer contributes a bounded number of roles, because every one of them travels in a header on every request.
/// </summary>
public class and_the_answer_names_too_many : Specification
{
    IReadOnlyList<string> _roles;
    int _ignored;

    void Because() => _roles = AnsweredRoles.Read(
        JsonSerializer.SerializeToElement(new { roles = Enumerable.Range(0, AnsweredRoles.MaximumCount + 5).Select(_ => $"role-{_}") }),
        out _ignored);

    [Fact] void should_keep_at_most_the_maximum() => _roles.Count.ShouldEqual(AnsweredRoles.MaximumCount);
    [Fact] void should_count_the_rest() => _ignored.ShouldEqual(5);
}
