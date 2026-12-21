// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Runtime.InteropServices;

namespace Cratis.AuthProxy.OnBehalfSessions;

/// <summary>The outcome of looking up an ended on-behalf session.</summary>
/// <param name="Status">Whether the end was found.</param>
/// <param name="Reason">The original reason when the session ended.</param>
[StructLayout(LayoutKind.Auto)]
public readonly record struct OnBehalfEndLookup(OnBehalfEndLookupStatus Status, OnBehalfSessionEndReason? Reason = null);
