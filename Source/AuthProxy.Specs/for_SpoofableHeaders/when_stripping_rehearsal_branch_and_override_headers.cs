// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.for_SpoofableHeaders;

/// <summary>
/// Nothing a caller sends about rehearsals, branches or availability overrides reaches a service: every spelling of
/// every one of those headers is removed on the way in and on the way out.
/// </summary>
public class when_stripping_rehearsal_branch_and_override_headers
{
    [Theory]
    [InlineData("x-cratis-rehearsal")]
    [InlineData("X-Cratis-Rehearsal")]
    [InlineData("X-CRATIS-REHEARSAL")]
    [InlineData("x_cratis_rehearsal")]
    [InlineData("x-cratis_rehearsal")]
    [InlineData("x-cratis-branch")]
    [InlineData("X-Cratis-Branch")]
    [InlineData("x_cratis_branch")]
    [InlineData("x-cratis-availability-overrides")]
    [InlineData("X-CRATIS-AVAILABILITY-OVERRIDES")]
    [InlineData("x_cratis_availability_overrides")]
    [InlineData("x-cratis-availability-override-permission")]
    [InlineData("X-Cratis-Availability-Override-Permission")]
    [InlineData("x_cratis_availability_override_permission")]
    public void should_strip_the_header_on_ingress_and_egress(string name)
    {
        var headers = new HeaderDictionary { [name] = "caller-chosen", ["Accept"] = "application/json" };
        using var request = new HttpRequestMessage();
        request.Headers.TryAddWithoutValidation(name, "caller-chosen");
        request.Headers.TryAddWithoutValidation(name, "caller-chosen-second");
        request.Headers.Add("Accept", "application/json");

        SpoofableHeaders.Strip(headers);
        SpoofableHeaders.Strip(request.Headers);

        headers.ContainsKey(name).ShouldBeFalse();
        request.Headers.NonValidated.Contains(name).ShouldBeFalse();
        headers["Accept"].ToString().ShouldEqual("application/json");
        request.Headers.GetValues("Accept").Single().ShouldEqual("application/json");
    }
}
