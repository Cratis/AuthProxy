// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Invites.for_InvitationLandingDestination;

public class when_checking_a_destination
{
    [Theory]
    [InlineData("/")]
    [InlineData("/projects/42")]
    [InlineData("/a?tab=team")]
    [InlineData("/projects?tab=1")]
    [InlineData("/a/b-c_d.e~f")]
    public void should_allow_a_same_site_landing_page(string destination) =>
        InvitationLandingDestination.IsAllowed(destination).ShouldBeTrue();

    [Theory]
    [InlineData("https://evil.test/x")]
    [InlineData("//evil.test")]
    [InlineData("/\\evil.test")]
    [InlineData("/a\\b")]
    [InlineData("javascript:alert(1)")]
    [InlineData("projects")]
    [InlineData("/x\ty")]
    [InlineData("/invite/abc")]
    [InlineData("/INVITE/abc")]
    [InlineData("/.cratis/logout")]
    [InlineData("/%69nvite/x")]
    [InlineData("/./invite")]
    [InlineData("/a/../invite")]
    [InlineData("/%2Ecratis/logout")]
    [InlineData("/.%63ratis")]
    [InlineData("/caf\u00e9")]
    [InlineData("/projects#team")]
    [InlineData("/a%2Fb")]
    [InlineData("/a%5Cb")]
    [InlineData("/a%zz")]
    [InlineData("/caf%C3%A9")]
    [InlineData("/%252ecratis/login/x")]
    [InlineData("/a%00")]
    [InlineData("/invite%20")]
    [InlineData("/a?q=%41")]
    [InlineData("")]
    public void should_refuse_an_unsafe_or_unsuitable_destination(string destination) =>
        InvitationLandingDestination.IsAllowed(destination).ShouldBeFalse();
}
