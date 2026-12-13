// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// A Required authority is a decision: a <c language="text">403</c> and a well-formed negative verdict both refuse the
/// caller, and nothing about the refused caller is remembered.
/// </summary>
public class and_a_required_authority_refuses_the_caller : given.a_resolver_with_role_authorities
{
    static readonly (string Label, HttpStatusCode Status, string Body)[] _answersOfTheAuthority =
    [
        ("forbidden-status", HttpStatusCode.Forbidden, ""),
        ("negative-verdict", HttpStatusCode.OK, NegativeBody)
    ];

    readonly List<string> _authorizedFor = [];
    readonly List<int> _statuses = [];
    readonly List<string> _sealedFor = [];

    void Establish() => _identity.IdentityVerification = C.IdentityVerificationMode.Required;

    async Task Because()
    {
        foreach (var (label, status, body) in _answersOfTheAuthority)
        {
            _answers[IdentityHost] = () => Response(status, body);
            var (context, result) = await Resolve();
            _statuses.Add(context.Response.StatusCode);
            if (result.IsAuthorized)
            {
                _authorizedFor.Add(label);
            }

            if (context.Response.Headers.SetCookie.Any(_ => _!.StartsWith($"{Cookies.IdentityAuthorization}=", StringComparison.Ordinal) && !_.Contains("expires=", StringComparison.OrdinalIgnoreCase)))
            {
                _sealedFor.Add(label);
            }
        }
    }

    [Fact] void should_authorize_for_neither_answer() => _authorizedFor.ShouldBeEmpty();
    [Fact] void should_answer_forbidden_for_both() => _statuses.Distinct().ShouldContainOnly([StatusCodes.Status403Forbidden]);
    [Fact] void should_seal_no_authorization() => _sealedFor.ShouldBeEmpty();
    [Fact] void should_not_ask_the_authorities_after_the_refusing_one() => HostsAsked().ShouldNotContain(ExtraHost);
}
