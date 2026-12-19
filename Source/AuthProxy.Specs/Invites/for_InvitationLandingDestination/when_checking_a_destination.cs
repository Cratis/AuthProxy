// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Invites.for_InvitationLandingDestination;

public class when_checking_a_destination
{
    [Theory]
    [InlineData("/")]
    [InlineData("/projects/42")]
    [InlineData("/a?tab=team#x")]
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
    [InlineData("")]
    public void should_refuse_an_unsafe_or_unsuitable_destination(string destination) =>
        InvitationLandingDestination.IsAllowed(destination).ShouldBeFalse();
}
