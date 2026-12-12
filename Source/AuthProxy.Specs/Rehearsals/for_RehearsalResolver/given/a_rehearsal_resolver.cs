// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace Cratis.AuthProxy.Rehearsals.for_RehearsalResolver.given;

public class a_rehearsal_resolver : Specification
{
    protected const string Staging = "Staging";
    protected const string Overrides = "v1.0123456789abcdef.BQ";

    protected C.AuthProxy _config;
    protected RehearsalCookies _cookies;
    protected IRehearsalConfirmations _confirmations;
    protected RehearsalSelectionLock _selectionLock;
    protected RehearsalResolver _resolver;
    protected DefaultHttpContext _context;
    protected ForwardedRehearsal _forwarded;

    void Establish()
    {
        _config = new C.AuthProxy { Rehearsals = new C.Rehearsals { Selection = new C.RehearsalSelection { Enabled = true } } };
        var monitor = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        monitor.CurrentValue.Returns(_ => _config);
        _cookies = Rehearsals.given.rehearsal_cookies.For(monitor);
        _confirmations = Substitute.For<IRehearsalConfirmations>();
        _selectionLock = Rehearsals.given.selection_lock.For(monitor);
        _resolver = new(monitor, _cookies, _confirmations, _selectionLock, Substitute.For<ILogger<RehearsalResolver>>());
        _context = ContextFor("user-id");
    }

    protected static DefaultHttpContext ContextFor(string user)
    {
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", user)], "aad")) };
        context.Request.Path = "/products";
        context.Response.Body = new MemoryStream();
        return context;
    }

    protected void Answer(RehearsalConfirmation confirmation) =>
        _confirmations.Confirm(Arg.Any<HttpContext>(), Arg.Any<string?>(), Arg.Any<RehearsalConfirmationPurpose>()).Returns(confirmation);
}
