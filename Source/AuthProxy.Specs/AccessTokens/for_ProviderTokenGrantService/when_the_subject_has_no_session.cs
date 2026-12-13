// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.AccessTokens.for_ProviderTokenGrantService;

public class when_the_subject_has_no_session : given.a_grant_service
{
    ProviderTokenGrantResult _result;

    void Establish() => _store.FindBySubject(default!, default!, CancellationToken.None).ReturnsForAnyArgs(Task.FromResult<string?>(null));

    async Task Because() => _result = await Grant();

    [Fact] void should_answer_that_there_is_no_token() => _result.StatusCode.ShouldEqual(404);
    [Fact] void should_name_the_error() => _result.ErrorCode.ShouldEqual("no_token");
}
