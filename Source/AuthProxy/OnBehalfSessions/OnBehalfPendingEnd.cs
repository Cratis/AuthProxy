// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>An ended session whose application notification is pending.</summary>
/// <param name="Session">The original session.</param>
/// <param name="Reason">Why the session ended.</param>
/// <param name="EndedAt">When the session first ended.</param>
/// <param name="Attempts">The number of failed sends recorded so far.</param>
public sealed record OnBehalfPendingEnd(OnBehalfSession Session, OnBehalfSessionEndReason Reason, DateTimeOffset EndedAt, int Attempts);
