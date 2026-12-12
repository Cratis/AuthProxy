// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Why AuthProxy asks the application to confirm a rehearsal, so the application can audit only real changes.
/// </summary>
public enum RehearsalConfirmationPurpose
{
    /// <summary>The caller is making a selection now (<c language="text">purpose=select</c>).</summary>
    Select = 0,

    /// <summary>An earlier selection is being confirmed again (<c language="text">purpose=revalidate</c>).</summary>
    Revalidate = 1,
}
