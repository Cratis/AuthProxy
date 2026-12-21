// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Identity.for_IdentityDetailsResolver.given;
using Microsoft.Extensions.Caching.Distributed;

namespace Cratis.AuthProxy.Identity.for_IdentityDetailsResolver;

[PerFactSpecificationLifecycle]
public class when_the_identity_epoch_cache_fails : a_canonical_identity_details_resolver
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task should_resolve_again_when_the_epoch_cannot_be_read_or_rotated(bool failRotation)
    {
        var backing = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = Substitute.For<IDistributedCache>();
        var unavailable = false;
        cache.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(call =>
            unavailable && !failRotation
                ? Task.FromException<byte[]?>(new InvalidOperationException())
                : backing.GetAsync(call.ArgAt<string>(0), call.ArgAt<CancellationToken>(1)));
        cache.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>()).Returns(call =>
            unavailable && failRotation
                ? Task.FromException(new InvalidOperationException())
                : backing.SetAsync(call.ArgAt<string>(0), call.ArgAt<byte[]>(1), call.ArgAt<DistributedCacheEntryOptions>(2), call.ArgAt<CancellationToken>(3)));
        cache.When(_ => _.Set(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>())).Do(call =>
        {
            if (unavailable && failRotation) throw new InvalidOperationException();
            backing.Set(call.ArgAt<string>(0), call.ArgAt<byte[]>(1), call.ArgAt<DistributedCacheEntryOptions>(2));
        });

        var replica = CreateReplica(cache);
        var principal = Principal("workforce-a", "https://identity-a.example.com");
        await replica.Resolve(new DefaultHttpContext(), principal, TenantId);
        await replica.Resolve(new DefaultHttpContext(), principal, TenantId);
        _handler.Calls.ShouldEqual(1);

        unavailable = true;
        if (failRotation)
        {
            replica.Forget(new DefaultHttpContext(), principal);
        }

        var result = await replica.Resolve(new DefaultHttpContext(), principal, TenantId);

        result.IsAuthorized.ShouldBeTrue();
        _handler.Calls.ShouldEqual(2);
    }
}
