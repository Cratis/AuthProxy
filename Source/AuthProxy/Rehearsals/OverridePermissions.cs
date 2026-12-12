// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Converts <see cref="OverridePermission"/> to and from its wire form: <c language="text">none</c>,
/// <c language="text">narrow</c> or <c language="text">widen</c>.
/// </summary>
public static class OverridePermissions
{
    /// <summary>
    /// Gets the wire form of a permission.
    /// </summary>
    /// <param name="permission">The permission.</param>
    /// <returns>The wire value.</returns>
    public static string ToWireValue(this OverridePermission permission) => permission switch
    {
        OverridePermission.Narrow => "narrow",
        OverridePermission.Widen => "widen",
        _ => "none",
    };

    /// <summary>
    /// Reads a permission from its wire form. Anything that is not exactly one of the three values is
    /// <see cref="OverridePermission.None"/>, so an unexpected answer never grants more.
    /// </summary>
    /// <param name="value">The wire value.</param>
    /// <returns>The permission.</returns>
    public static OverridePermission FromWireValue(string? value) => value switch
    {
        "narrow" => OverridePermission.Narrow,
        "widen" => OverridePermission.Widen,
        _ => OverridePermission.None,
    };
}
