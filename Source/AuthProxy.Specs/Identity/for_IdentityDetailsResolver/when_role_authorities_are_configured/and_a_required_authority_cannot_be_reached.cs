// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.Arc.Identity;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// A Required authority that cannot be asked refuses the caller the way an unreachable Required service does: as an
/// unavailable verification, not as a denial of the person.
/// </summary>
public class and_a_required_authority_cannot_be_reached : given.a_resolver_with_role_authorities
{
    DefaultHttpContext _context;
    IdentityProviderResult _result;

    void Establish()
    {
        _identity.IdentityVerification = C.IdentityVerificationMode.Required;
        _answers[IdentityHost] = () => throw new HttpRequestException("unreachable");
    }

    async Task Because() => (_context, _result) = await Resolve();

    [Fact] void should_not_authorize_the_caller() => _result.IsAuthorized.ShouldBeFalse();
    [Fact] void should_answer_service_unavailable() => _context.Response.StatusCode.ShouldEqual(StatusCodes.Status503ServiceUnavailable);
    [Fact] void should_add_no_roles() => ServiceRoles.For(_context, "main").ShouldBeEmpty();
}
