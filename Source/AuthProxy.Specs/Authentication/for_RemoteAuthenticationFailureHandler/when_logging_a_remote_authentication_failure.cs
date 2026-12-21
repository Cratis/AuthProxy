// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Cratis.AuthProxy.Links;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;

namespace Cratis.AuthProxy.Authentication.for_RemoteAuthenticationFailureHandler;

/// <summary>
/// Verifies that remote failures are diagnosable without writing provider-supplied personal data to the log.
/// </summary>
public class when_logging_a_remote_authentication_failure : Specification
{
    const string ProviderEmail = "account-fixture@example.test";
    const string ProviderMessage = $"provider-detail for {ProviderEmail}";
    const string InnerMessage = "inner-provider-detail";

    /// <summary>
    /// Checks the emitted structured reason and verifies that raw provider details are not logged.
    /// </summary>
    /// <param name="error">The optional provider-supplied protocol error.</param>
    /// <param name="linkMode">Whether the failure occurred while linking credentials.</param>
    /// <param name="reason">The expected bounded reason.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    [Theory]
    [InlineData("invalid_grant", false, "invalid_grant")]
    [InlineData(ProviderEmail, true, "other")]
    [InlineData(null, false, nameof(AuthenticationFailureException))]
    public async Task should_log_only_the_scheme_and_a_bounded_reason(string? error, bool linkMode, string reason)
    {
        const string Scheme = "microsoft";
        var logger = new RecordingLogger();
        var loggerFactory = Substitute.For<ILoggerFactory>();
        loggerFactory.CreateLogger(Arg.Any<string>()).Returns(logger);
        await using var services = new ServiceCollection()
            .AddSingleton(loggerFactory)
            .AddSingleton(Substitute.For<IErrorPageProvider>())
            .AddOptions()
            .BuildServiceProvider();
        var httpContext = new DefaultHttpContext { RequestServices = services };
        var scheme = new AuthenticationScheme(Scheme, Scheme, typeof(OpenIdConnectHandler));
        var exception = new AuthenticationFailureException(ProviderMessage, new InvalidOperationException(InnerMessage));
        if (error is not null)
        {
            exception.Data["error"] = error;
        }
        var failure = new RemoteFailureContext(httpContext, scheme, new RemoteAuthenticationOptions(), exception)
        {
            Properties = new AuthenticationProperties()
        };
        if (linkMode)
        {
            failure.Properties.Items[LinkMiddleware.LinkModePropertyKey] = "true";
        }

        await RemoteAuthenticationFailureHandler.HandleRemoteFailure(failure);

        logger.Entries.Exists(entry => entry.Exception is not null
            || new[] { entry.Text }.Concat(entry.Fields.Select(field => field.Value?.ToString() ?? string.Empty))
                .Any(value => value.Contains("provider-detail", StringComparison.Ordinal)
                    || value.Contains(ProviderEmail, StringComparison.Ordinal))).ShouldBeFalse();
        var fields = logger.Entries.Single(entry => entry.Fields.ContainsKey("Reason")).Fields;
        (fields["Scheme"], fields["Reason"]).ShouldEqual(((object?)Scheme, (object?)reason));
    }

    sealed class RecordingLogger : ILogger
    {
        public List<(Dictionary<string, object?> Fields, string Text, Exception? Exception)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((
                state is IEnumerable<KeyValuePair<string, object?>> fields ? fields.ToDictionary(StringComparer.Ordinal) : [],
                formatter(state, exception),
                exception));
    }
}
