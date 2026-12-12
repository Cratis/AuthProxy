// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// What one poll of the live operator-lock source returned.
/// </summary>
/// <param name="Status">What the source answered.</param>
/// <param name="Enabled">The live value, when <see cref="RehearsalSelectionPollStatus.Value"/>.</param>
/// <param name="Version">The version of the live value, when <see cref="RehearsalSelectionPollStatus.Value"/>.</param>
/// <param name="ETag">The entity tag of the answer, if the source sent one.</param>
public sealed record RehearsalSelectionPoll(RehearsalSelectionPollStatus Status, bool Enabled = false, long Version = 0, string? ETag = null)
{
    /// <summary>
    /// The source answered <c language="text">304 Not Modified</c>.
    /// </summary>
    public static readonly RehearsalSelectionPoll NotModified = new(RehearsalSelectionPollStatus.NotModified);

    /// <summary>
    /// The source answered something that is not a live value.
    /// </summary>
    public static readonly RehearsalSelectionPoll Malformed = new(RehearsalSelectionPollStatus.Malformed);

    /// <summary>
    /// The source could not be reached, or answered with an error.
    /// </summary>
    public static readonly RehearsalSelectionPoll Failed = new(RehearsalSelectionPollStatus.Failed);

    /// <summary>
    /// Creates a poll that returned a live value.
    /// </summary>
    /// <param name="enabled">Whether the lock is open.</param>
    /// <param name="version">The version of the value.</param>
    /// <param name="etag">The entity tag, if any.</param>
    /// <returns>The poll.</returns>
    public static RehearsalSelectionPoll Answered(bool enabled, long version, string? etag = null) =>
        new(RehearsalSelectionPollStatus.Value, enabled, version, etag);
}
