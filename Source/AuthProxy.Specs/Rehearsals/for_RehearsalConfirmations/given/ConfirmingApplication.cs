// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Net;
using System.Text;
using Cratis.AuthProxy.ForwardedIdentity;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalConfirmations.given;

/// <summary>
/// An application answering <c language="text">/.cratis/rehearsals/selectable</c>, and the confirmations that ask it.
/// </summary>
public sealed class ConfirmingApplication : IDisposable
{
    public ConfirmingApplication()
    {
        Config = new C.AuthProxy
        {
            Session = new C.Session { TenantRevalidationInterval = TimeSpan.FromMinutes(10) },
            Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = true } },
            Services = new Dictionary<string, C.Service>
            {
                ["app"] = new() { Backend = new C.ServiceEndpoint { BaseUrl = "https://app.internal/" } }
            }
        };
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(_ => Config);
        Signer = Substitute.For<IForwardedIdentitySigner>();
        Signer.Sign(Arg.Any<HttpRequestMessage>(), Arg.Any<ForwardedIdentitySigningTarget>()).Returns(ForwardedIdentitySigningOutcome.SignatureCreated);
        var clients = Substitute.For<IHttpClientFactory>();
        clients.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(new Answering(this)));
        Cache = new MemoryCache(new MemoryCacheOptions());
        Confirmations = new(monitor, clients, Signer, Cache, Substitute.For<ILogger<RehearsalConfirmations>>());
        Context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-id")], "aad")) };
        Context.Items[TenancyMiddleware.TenantIdItemKey] = "tenant-a";
    }

    public C.AuthProxy Config { get; }

    public IForwardedIdentitySigner Signer { get; }

    public MemoryCache Cache { get; }

    public RehearsalConfirmations Confirmations { get; }

    public DefaultHttpContext Context { get; }

    public List<HttpRequestMessage> Requests { get; } = [];

    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    public string Answer { get; set; } = """{ "rehearsals": ["Staging", "Sandbox"], "overridePermission": "narrow" }""";

    public Task<RehearsalConfirmation> Confirm(string? rehearsal, RehearsalConfirmationPurpose purpose = RehearsalConfirmationPurpose.Select) =>
        Confirmations.Confirm(Context, rehearsal, purpose);

    public void Dispose() => Cache.Dispose();

    sealed class Answering(ConfirmingApplication owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            owner.Requests.Add(request);
            return Task.FromResult(new HttpResponseMessage(owner.Status)
            {
                Content = new StringContent(owner.Answer, Encoding.UTF8, "application/json")
            });
        }
    }
}
