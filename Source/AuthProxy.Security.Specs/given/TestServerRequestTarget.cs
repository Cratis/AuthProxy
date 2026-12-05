// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Security.given;

/// <summary>Supplies a canonical target for TestServer fixtures that do not exercise wire-level parsing.</summary>
sealed class TestServerRequestTarget : IStartupFilter
{
    public static void Configure(IWebHostBuilder builder) =>
        builder.ConfigureTestServices(services => services.AddSingleton<IStartupFilter, TestServerRequestTarget>());

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use((context, continuation) =>
        {
            var request = context.Request;
            var feature = context.Features.GetRequiredFeature<IHttpRequestFeature>();
            if (string.IsNullOrEmpty(feature.RawTarget))
            {
                feature.RawTarget = (request.PathBase + request.Path).ToUriComponent() + request.QueryString.ToUriComponent();
            }

            return continuation(context);
        });
        next(app);
    };
}
