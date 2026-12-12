// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Configuration;

/// <summary>
/// Represents the rehearsal selection settings, bound from <c language="text">Cratis:AuthProxy:Rehearsals:Selection</c>.
/// </summary>
public class RehearsalSelection
{
    /// <summary>
    /// Gets or sets a value indicating whether rehearsals may be selected through AuthProxy — the operator lock.
    /// </summary>
    /// <remarks>
    /// Off by default. While it is off, AuthProxy refuses <c language="text">/.cratis/select-rehearsal</c> and
    /// <c language="text">/.cratis/availability-overrides</c>, forwards no rehearsal and no overrides, refuses a token
    /// that names a rehearsal, and reports <c language="text">disabled-by-operator</c> from <c language="text">/.cratis/switching</c>.
    /// The application's own switching setting is the second lock; both must be open.
    /// <para>
    /// With a <see cref="Source"/>, this is the configured default: a fresh live value wins over it.
    /// </para>
    /// </remarks>
    public bool Enabled { get; set; }

    /// <summary>
    /// Gets or sets the optional live source of the operator lock. Leave unset to use <see cref="Enabled"/> alone.
    /// </summary>
    public RehearsalSelectionSource? Source { get; set; }

    /// <summary>
    /// Gets or sets the name of the service whose backend confirms a selection at
    /// <c language="text">/.cratis/rehearsals/selectable</c>, and whose forwarded-identity signing is used for that call.
    /// </summary>
    /// <remarks>
    /// Leave empty to use the default service, or the only service with a backend. The service must sign forwarded
    /// identity with the HMAC proof (<c language="text">v1</c>), because only its <c language="text">v3</c> extension covers the
    /// rehearsal it is told about.
    /// </remarks>
    public string Service { get; set; } = string.Empty;
}
