// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Authentication;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.when_resolving;

/// <summary>
/// A machine client runs in the rehearsal its client registration names, without asking the application and whatever
/// cookies the request carries.
/// </summary>
public class and_the_caller_is_a_registered_machine_client : given.a_rehearsal_resolver
{
    void Establish()
    {
        _config.Rehearsals.Clients["nightly-import"] = Staging;
        _context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("client_id", "nightly-import")], ClientCredentialsDefaults.AuthenticationScheme));
        _context.Request.Headers.Cookie = $"{Cookies.Rehearsal}=anything";
    }

    async Task Because() => _forwarded = await _resolver.Resolve(_context);

    [Fact] void should_forward_the_registered_rehearsal() => _forwarded.Rehearsal.ShouldEqual(Staging);
    [Fact] void should_not_forward_overrides() => _forwarded.ForwardedOverrides.ShouldBeNull();
    [Fact] void should_not_ask_the_application() => _confirmations.DidNotReceiveWithAnyArgs().Confirm(default!, default, default);
}
