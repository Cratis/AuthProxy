// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.given;
using Microsoft.Extensions.Caching.Distributed;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver;

[PerFactSpecificationLifecycle]
public class when_the_identity_epoch_changes_on_another_replica : a_canonical_identity_details_resolver
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task should_resolve_again_after_the_invitation_completes(bool carrySealedAuthorization)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var receiver = CreateReplica(cache);
        var replica = CreateReplica(cache, sealAuthorization: true);
        var principal = Principal("workforce-a", "https://identity-a.example.com");
        var before = new DefaultHttpContext();
        await replica.Resolve(before, principal, TenantId);
        var request = new DefaultHttpContext();
        if (carrySealedAuthorization)
        {
            var authorization = before.Response.Headers.SetCookie.Single(cookie => cookie.StartsWith($"{Cookies.IdentityAuthorization}=", StringComparison.Ordinal));
            request.Request.Headers.Cookie = authorization.Split(';', 2)[0];
        }

        await replica.Resolve(request, principal, TenantId);
        _handler.Calls.ShouldEqual(1);

        receiver.Forget(new DefaultHttpContext(), principal);
        await replica.Resolve(request, principal, TenantId);

        _handler.Calls.ShouldEqual(2);
    }
}
