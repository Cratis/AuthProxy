// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalSelectionSourcePoller;

/// <summary>
/// Each wait varies by up to a tenth either way, so replicas do not poll in step.
/// </summary>
public class when_varying_the_interval
{
    [Theory]
    [InlineData(0.0, 27.0)]
    [InlineData(0.5, 30.0)]
    [InlineData(0.999, 32.994)]
    public void should_stay_within_a_tenth(double sample, double seconds) =>
        Math.Round(RehearsalSelectionSourcePoller.WithJitter(TimeSpan.FromSeconds(30), sample).TotalSeconds, 3, MidpointRounding.AwayFromZero).ShouldEqual(seconds);
}
