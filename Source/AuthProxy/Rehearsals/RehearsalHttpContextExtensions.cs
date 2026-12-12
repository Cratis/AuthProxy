// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Diagnostics.CodeAnalysis;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Carries the rehearsal resolved for a request from where it is decided to where it is forwarded.
/// </summary>
public static class RehearsalHttpContextExtensions
{
    /// <summary>
    /// The <see cref="HttpContext.Items"/> key holding the <see cref="ForwardedRehearsal"/>.
    /// </summary>
    public const string ItemKey = "Cratis.AuthProxy.Rehearsal";

    /// <summary>
    /// Gets the rehearsal resolved for the request, if any.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="rehearsal">The resolved rehearsal.</param>
    /// <returns><see langword="true"/> when something is to be forwarded; otherwise <see langword="false"/>.</returns>
    public static bool TryGetForwardedRehearsal(this HttpContext context, [NotNullWhen(true)] out ForwardedRehearsal? rehearsal)
    {
        rehearsal = context.Items.TryGetValue(ItemKey, out var item) ? item as ForwardedRehearsal : null;
        return rehearsal is not null;
    }

    /// <summary>
    /// Records the rehearsal resolved for the request.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/>.</param>
    /// <param name="rehearsal">The resolved rehearsal.</param>
    public static void SetForwardedRehearsal(this HttpContext context, ForwardedRehearsal rehearsal)
    {
        if (rehearsal.IsEmpty)
        {
            context.Items.Remove(ItemKey);
            return;
        }

        context.Items[ItemKey] = rehearsal;
    }
}
