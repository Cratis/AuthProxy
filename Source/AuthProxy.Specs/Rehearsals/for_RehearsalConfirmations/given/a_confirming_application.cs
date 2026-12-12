// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations.given;

public class a_confirming_application : Specification
{
    protected const string Staging = "Staging";

    protected ConfirmingApplication _application;
    protected RehearsalConfirmation _result;

    void Establish() => _application = new();

    void Destroy() => _application.Dispose();
}
