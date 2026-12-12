// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text;

namespace Cratis.AuthProxy.Rehearsals.given;

/// <summary>
/// A live operator-lock source answering what a specification sets, and the reader that polls it.
/// </summary>
public sealed class LiveSource
{
    public LiveSource()
    {
        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(RehearsalSelectionSourceReader.HttpClientName).Returns(_ => new HttpClient(new Answering(this)));
        Reader = new(clients, Substitute.For<ILogger<RehearsalSelectionSourceReader>>());
    }

    public C.RehearsalSelectionSource Source { get; } = selection_lock.Source;

    public RehearsalSelectionSourceReader Reader { get; }

    public List<HttpRequestMessage> Requests { get; } = [];

    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    public string Body { get; set; } = """{ "enabled": true, "version": 7 }""";

    public string ContentType { get; set; } = "application/json";

    public string? ETag { get; set; }

    public Exception? Failure { get; set; }

    public Task<RehearsalSelectionPoll> Read(string? etag = null) => Reader.Read(Source, etag, CancellationToken.None);

    sealed class Answering(LiveSource owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            owner.Requests.Add(request);
            if (owner.Failure is not null)
            {
                return Task.FromException<HttpResponseMessage>(owner.Failure);
            }

            var response = new HttpResponseMessage(owner.Status)
            {
                Content = new StringContent(owner.Body, Encoding.UTF8, owner.ContentType),
            };
            if (owner.ETag is not null)
            {
                response.Headers.TryAddWithoutValidation("ETag", owner.ETag);
            }

            return Task.FromResult(response);
        }
    }
}
