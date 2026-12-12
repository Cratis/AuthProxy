// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalName;

public class when_checking_a_name
{
    [Theory]
    [InlineData("Staging", true)]
    [InlineData("s", true)]
    [InlineData("partner-test-2", true)]
    [InlineData("A234567890123456789012345678901b", true)]
    [InlineData("A234567890123456789012345678901bc", false)]
    [InlineData("Production", false)]
    [InlineData("PRODUCTION", false)]
    [InlineData("main", false)]
    [InlineData("2staging", false)]
    [InlineData("-staging", false)]
    [InlineData("staging_one", false)]
    [InlineData("staging\n", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void should_accept_only_rehearsal_names(string? name, bool valid) => RehearsalName.IsValid(name).ShouldEqual(valid);
}
