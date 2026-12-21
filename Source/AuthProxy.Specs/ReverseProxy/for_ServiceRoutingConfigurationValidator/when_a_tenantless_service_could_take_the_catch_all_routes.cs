// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.ReverseProxy.for_ServiceRoutingConfigurationValidator;

public class when_a_tenantless_service_could_take_the_catch_all_routes : given.a_service_routing_validator
{
    ValidateOptionsResult _unrouted;
    ValidateOptionsResult _default;
    ValidateOptionsResult _underAPrefix;

    void Because()
    {
        var backend = new C.ServiceEndpoint { BaseUrl = "http://lobby/" };
        _unrouted = new ServiceRoutingConfigurationValidator().Validate(null, new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service> { ["lobby"] = new() { Backend = backend, Tenantless = true } },
        });
        _default = new ServiceRoutingConfigurationValidator().Validate(null, new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service> { ["lobby"] = new() { Backend = backend, Tenantless = true, Default = true } },
        });
        _underAPrefix = new ServiceRoutingConfigurationValidator().Validate(null, new C.AuthProxy
        {
            Services = new Dictionary<string, C.Service> { ["lobby"] = new() { Backend = backend, Tenantless = true, PathPrefix = "/lobby" } },
        });
    }

    [Fact] void should_refuse_one_without_hosts_or_a_prefix() => _unrouted.Failed.ShouldBeTrue();
    [Fact] void should_refuse_the_default_service() => _default.Failed.ShouldBeTrue();
    [Fact] void should_accept_one_under_its_own_prefix() => _underAPrefix.Succeeded.ShouldBeTrue();
}
