// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.when_role_authorities_are_configured;

/// <summary>
/// A best-effort authority only contributes roles. Refusing, failing or answering something unreadable contributes
/// nothing and refuses nobody, and the other authorities still count.
/// </summary>
public class and_a_best_effort_authority_fails : given.a_resolver_with_role_authorities
{
    static readonly (string Label, Func<HttpResponseMessage> Answer)[] _failures =
    [
        ("forbidden", () => Response(HttpStatusCode.Forbidden)),
        ("negative-verdict-with-roles", () => Response(HttpStatusCode.OK, /*lang=json,strict*/ "{\"isAuthorized\":false,\"roles\":[\"Maintainer\"]}")),
        ("server-error", () => Response(HttpStatusCode.InternalServerError)),
        ("unreadable", () => Response(HttpStatusCode.OK, "{not-json")),
        ("unreachable", () => throw new HttpRequestException("unreachable"))
    ];

    readonly List<string> _refusedFor = [];
    readonly List<string[]> _roles = [];

    async Task Because()
    {
        foreach (var (label, answer) in _failures)
        {
            _answers[IdentityHost] = answer;
            var (context, result) = await Resolve();
            if (!result.IsAuthorized)
            {
                _refusedFor.Add(label);
            }

            _roles.Add([.. ServiceRoles.For(context, "main")]);
        }
    }

    [Fact] void should_refuse_for_none_of_them() => _refusedFor.ShouldBeEmpty();
    [Fact] void should_keep_only_the_roles_of_the_other_authority() => _roles.TrueForAll(roles => roles.SequenceEqual(["Auditor", "Reader"])).ShouldBeTrue();
}
