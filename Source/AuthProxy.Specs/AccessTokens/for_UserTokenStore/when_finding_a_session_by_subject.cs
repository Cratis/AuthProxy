// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.AccessTokens.given;

namespace Cratis.AuthProxy.AccessTokens.for_UserTokenStore;

public class when_finding_a_session_by_subject : a_user_token_store
{
    string _older;
    string _newer;
    string? _found;
    string? _otherSubject;
    string? _otherScheme;
    string? _afterRemoval;
    string? _afterOlderRemoval;

    async Task Because()
    {
        _older = await _store.Create(new("github", "first") { Subject = "42" }, CancellationToken.None);
        _newer = await _store.Create(new("github", "second") { Subject = "42" }, CancellationToken.None);
        _found = await _store.FindBySubject("github", "42", CancellationToken.None);
        _otherSubject = await _store.FindBySubject("github", "43", CancellationToken.None);
        _otherScheme = await _store.FindBySubject("workforce", "42", CancellationToken.None);

        await _store.Remove(_older, CancellationToken.None);
        _afterOlderRemoval = await _store.FindBySubject("github", "42", CancellationToken.None);

        await _store.Remove(_newer, CancellationToken.None);
        _afterRemoval = await _store.FindBySubject("github", "42", CancellationToken.None);
    }

    [Fact] void should_find_the_newest_session() => _found.ShouldEqual(_newer);
    [Fact] void should_not_find_another_subject() => _otherSubject.ShouldBeNull();
    [Fact] void should_not_find_the_subject_at_another_provider() => _otherScheme.ShouldBeNull();
    [Fact] void should_keep_the_newest_when_an_older_session_ends() => _afterOlderRemoval.ShouldEqual(_newer);
    [Fact] void should_find_nothing_once_the_newest_session_ends() => _afterRemoval.ShouldBeNull();
}
