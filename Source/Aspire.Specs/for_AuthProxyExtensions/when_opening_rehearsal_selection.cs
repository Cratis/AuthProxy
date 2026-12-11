// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Aspire.for_AuthProxyExtensions;

public class when_opening_rehearsal_selection : given.an_auth_proxy_resource
{
    Dictionary<string, string> _environment;

    void Establish() => _resource
        .WithRehearsalSelection("portal")
        .WithRehearsalClient("nightly-import", "Staging");

    async Task Because() => _environment = await EnvironmentVariables();

    [Fact] void should_open_the_operator_lock() => _environment["Cratis__AuthProxy__Rehearsals__Selection__Enabled"].ShouldEqual(bool.TrueString);
    [Fact] void should_name_the_confirming_service() => _environment["Cratis__AuthProxy__Rehearsals__Selection__Service"].ShouldEqual("portal");
    [Fact] void should_register_the_machine_client() => _environment["Cratis__AuthProxy__Rehearsals__Clients__nightly-import"].ShouldEqual("Staging");
}
