// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.IdentityModel.Tokens;

namespace Cratis.AuthProxy.BearerRoutes.for_BearerIssuerMetadata;

public class when_a_refresh_has_only_unusable_signing_keys : given.a_cached_issuer
{
    IReadOnlyCollection<SecurityKey>? _refreshed;
    IReadOnlyCollection<SecurityKey>? _cached;

    void Establish() => Handler.UnusableKeys = true;

    async Task Because()
    {
        _refreshed = await Metadata.GetSigningKeys(Issuer, TestContext.Current.CancellationToken, refresh: true);
        _cached = await Metadata.GetSigningKeys(Issuer, TestContext.Current.CancellationToken);
    }

    [Fact] void should_return_the_last_trusted_keys_to_the_refreshing_caller() => _refreshed!.Single().KeyId.ShouldEqual("known");
    [Fact] void should_keep_the_last_trusted_keys_cached() => _cached!.Single().KeyId.ShouldEqual("known");
}
