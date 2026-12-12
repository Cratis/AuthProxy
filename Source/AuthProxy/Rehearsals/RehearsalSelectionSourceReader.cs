// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Net.Http.Headers;
using C = Cratis.AuthProxy.Configuration;

namespace Cratis.AuthProxy.Rehearsals;

/// <summary>
/// Reads the live operator-lock value: <c language="text">GET Url</c> with <c language="text">Authorization: Bearer</c>
/// and <c language="text">If-None-Match</c>, expecting <c language="text">200 application/json {"enabled": true|false, "version": &lt;int64&gt;}</c>
/// or <c language="text">304</c>.
/// </summary>
/// <remarks>
/// Neither the URL nor the credential is ever logged. Redirects are not followed, so the credential is sent to the
/// configured URL only, and a body is read up to <see cref="MaximumBodyLength"/> bytes.
/// </remarks>
/// <param name="httpClientFactory">The HTTP client factory.</param>
/// <param name="logger">The logger.</param>
public sealed class RehearsalSelectionSourceReader(IHttpClientFactory httpClientFactory, ILogger<RehearsalSelectionSourceReader> logger)
{
    /// <summary>
    /// The name of the HTTP client used to poll the source.
    /// </summary>
    public const string HttpClientName = "RehearsalSelectionSource";

    /// <summary>
    /// The longest body read from the source.
    /// </summary>
    public const int MaximumBodyLength = 4096;

    /// <summary>
    /// The longest one poll may take.
    /// </summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Polls the source once.
    /// </summary>
    /// <param name="source">The source.</param>
    /// <param name="etag">The entity tag of the value held, if any.</param>
    /// <param name="cancellationToken">Stops the poll when AuthProxy stops.</param>
    /// <returns>What the source answered.</returns>
    public async Task<RehearsalSelectionPoll> Read(C.RehearsalSelectionSource source, string? etag, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, source.Url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", source.Credential);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrEmpty(etag))
        {
            request.Headers.TryAddWithoutValidation("If-None-Match", etag);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        try
        {
            using var client = httpClientFactory.CreateClient(HttpClientName);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                return RehearsalSelectionPoll.NotModified;
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                logger.SourceAnsweredError((int)response.StatusCode);
                return RehearsalSelectionPoll.Failed;
            }

            return await ReadValue(response, timeout.Token);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested && exception is HttpRequestException or OperationCanceledException or IOException)
        {
            logger.SourceUnreachable(exception.GetType().Name);
            return RehearsalSelectionPoll.Failed;
        }
    }

    static async Task<RehearsalSelectionPoll> ReadValue(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase)
            || response.Content.Headers.ContentLength is > MaximumBodyLength)
        {
            return RehearsalSelectionPoll.Malformed;
        }

        await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[MaximumBodyLength + 1];
        var length = 0;
        int read;
        while (length < buffer.Length && (read = await body.ReadAsync(buffer.AsMemory(length), cancellationToken)) > 0)
        {
            length += read;
        }

        if (length > MaximumBodyLength)
        {
            return RehearsalSelectionPoll.Malformed;
        }

        try
        {
            using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("enabled", out var enabled)
                || enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || !root.TryGetProperty("version", out var version)
                || version.ValueKind != JsonValueKind.Number
                || !version.TryGetInt64(out var number))
            {
                return RehearsalSelectionPoll.Malformed;
            }

            return RehearsalSelectionPoll.Answered(enabled.GetBoolean(), number, response.Headers.ETag?.ToString());
        }
        catch (JsonException)
        {
            return RehearsalSelectionPoll.Malformed;
        }
    }
}
