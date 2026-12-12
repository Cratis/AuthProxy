// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text;
using System.Text.Json;

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalEndpoints.given;

public class rehearsal_endpoints : Specification
{
    protected const string Staging = "Staging";
    protected const string Overrides = "v1.0123456789abcdef.BQ";

    protected C.AuthProxy _config;
    protected RehearsalCookies _cookies;
    protected IRehearsalConfirmations _confirmations;
    protected RehearsalSelectionLock _selectionLock;
    protected RehearsalEndpoints _endpoints;
    protected DefaultHttpContext _context;
    protected bool _handled;

    void Establish()
    {
        _config = new C.AuthProxy { Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = true } } };
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(_ => _config);
        _cookies = Rehearsals.given.rehearsal_cookies.For(monitor);
        _confirmations = Substitute.For<IRehearsalConfirmations>();
        _selectionLock = Rehearsals.given.selection_lock.For(monitor);
        var resolver = new RehearsalResolver(monitor, _cookies, _confirmations, _selectionLock, Substitute.For<ILogger<RehearsalResolver>>());
        _endpoints = new(monitor, _cookies, _confirmations, resolver, _selectionLock);
        _context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-id")], "aad")) };
        _context.Request.Scheme = "https";
        _context.Request.Host = new("app.example.com");
        _context.Response.Body = new MemoryStream();
    }

    protected void Post(string path, string json)
    {
        _context.Request.Method = HttpMethods.Post;
        _context.Request.Path = path;
        _context.Request.ContentType = "application/json";
        _context.Request.Headers["Sec-Fetch-Site"] = "same-origin";
        var body = Encoding.UTF8.GetBytes(json);
        _context.Request.ContentLength = body.Length;
        _context.Request.Body = new MemoryStream(body);
    }

    protected void Get(string path)
    {
        _context.Request.Method = HttpMethods.Get;
        _context.Request.Path = path;
    }

    protected void Answer(RehearsalConfirmation confirmation) =>
        _confirmations.Confirm(Arg.Any<HttpContext>(), Arg.Any<string?>(), Arg.Any<RehearsalConfirmationPurpose>()).Returns(confirmation);

    protected JsonElement Body()
    {
        _context.Response.Body.Position = 0;
        return JsonDocument.Parse(_context.Response.Body).RootElement.Clone();
    }
}
