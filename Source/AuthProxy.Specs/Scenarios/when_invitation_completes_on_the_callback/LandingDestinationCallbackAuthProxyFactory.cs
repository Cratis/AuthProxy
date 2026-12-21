// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Hosting;

namespace Cratis.AuthProxy.Scenarios.when_invitation_completes_on_the_callback;

/// <summary>
/// Configures callback scenarios with the invitation landing destination claim enabled.
/// </summary>
public sealed class LandingDestinationCallbackAuthProxyFactory : CallbackAuthProxyFactory
{
    public const string LandingClaim = "landing_destination";

    /// <inheritdoc/>
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseSetting($"{C.AuthProxy.SectionKey}:Invite:LandingDestinationClaim", LandingClaim);
    }
}
