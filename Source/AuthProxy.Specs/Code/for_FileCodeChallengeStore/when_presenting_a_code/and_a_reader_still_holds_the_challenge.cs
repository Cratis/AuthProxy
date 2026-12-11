// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text.Json;

namespace Cratis.AuthProxy.Code.for_FileCodeChallengeStore.when_presenting_a_code;

public class and_a_reader_still_holds_the_challenge : given.a_store_with_a_challenge
{
    CodeVerification _result = null!;
    CodeChallenge? _previous;

    public static bool IsWindows => OperatingSystem.IsWindows();

    async Task Because()
    {
        var file = Directory.EnumerateFiles(_path, "*.json").Single();

        // Keep the old file open across the commit without timing a read to the write.
        await using var reader = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        _result = await _store.Verify(Scheme, _challenge.Id, TheCode, MaxAttempts);
        _previous = await JsonSerializer.DeserializeAsync<CodeChallenge>(reader);
    }

    [Fact(Skip = "Replacing an open file is not portable to Windows.", SkipWhen = nameof(IsWindows))]
    void should_commit_without_changing_the_state_visible_to_the_existing_reader()
    {
        _result.Outcome.ShouldEqual(CodeVerificationOutcome.Verified);
        _previous.ShouldEqual(_challenge);
    }
}
