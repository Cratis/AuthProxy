// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text;
using Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.given;
using Microsoft.Net.Http.Headers;

namespace Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.when_negotiating_a_page;

public class and_the_header_matches : Specification
{
    [Theory]
    [InlineData("nb", "nb")]
    [InlineData("nb;q=0.1, sv;q=0.9", "sv")]
    [InlineData("nb;q=0.9, sv;q=0.1", "nb")]
    [InlineData("nb;q=0.6, sv;q=0.6", "nb")]
    [InlineData("nb;q=0, sv;q=0.1", "sv")]
    [InlineData("nb-NO", "nb")]
    [InlineData("no", "nb")]
    [InlineData("NO-no", "nb")]
    [InlineData("sv, nb;q=0.2, nb;q=1", "sv")]
    [InlineData("fr", "fr-CA")]
    public async Task should_serve_the_best_available_translation(string header, string expected)
    {
        using var pages = new a_page_directory();
        pages.AddDefaultPage();
        pages.AddTranslation("nb", "<!doctype html><html lang='en'><head></head><body>nb:{{message}}</body></html>");
        pages.AddTranslation("sv", "<!doctype html><HTML data-note='lang=en' LANG=en><head></head><body>sv:{{message}}</body></HTML>");
        pages.AddTranslation("fr-CA", "<!doctype html><html><head></head><body>fr-CA:{{message}}</body></html>");
        var provider = pages.CreateProvider();
        await using var body = new MemoryStream();
        var context = new DefaultHttpContext();
        context.Response.Body = body;
        context.Response.Headers.Vary = HeaderNames.Cookie;
        context.Request.Headers.AcceptLanguage = header;

        await provider.WriteErrorPageAsync(context, WellKnownPageNames.NotAuthorized, StatusCodes.Status403Forbidden, new Dictionary<string, string> { ["{{message}}"] = "value" });

        context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
        context.Response.Headers.ContentLanguage.ToString().ShouldEqual(expected);
        context.Response.Headers.GetCommaSeparatedValues(HeaderNames.Vary).ShouldContainOnly(HeaderNames.Cookie, HeaderNames.AcceptLanguage);
        var html = Encoding.UTF8.GetString(body.ToArray());
        html.ShouldContain($"lang=\"{expected}\"");
        html.ShouldContain($">{expected}:value<");
    }
}
