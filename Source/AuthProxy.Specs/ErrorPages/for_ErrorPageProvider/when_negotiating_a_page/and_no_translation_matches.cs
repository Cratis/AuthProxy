// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text;
using Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.given;
using Microsoft.Net.Http.Headers;

namespace Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.when_negotiating_a_page;

public class and_no_translation_matches : Specification
{
    public static TheoryData<string?> Headers => new()
    {
        (string?)null,
        "da",
        "de",
        "nb;q=0",
        "*",
        "nb;q=bogus, nb",
        "nb;q=1.001, nb",
        "../nb, nb",
        "..%2fnb, nb",
        "nb%2Fno, nb",
        "..\\nb, nb",
        "nb\0, nb",
        "???",
        "nb" + new string(' ', 8192),
        "nb," + string.Join(',', Enumerable.Repeat("zz", 32))
    };

    [Theory]
    [MemberData(nameof(Headers))]
    public async Task should_serve_the_default_without_a_content_language(string? header)
    {
        using var pages = new a_page_directory();
        pages.AddDefaultPage();
        pages.AddTranslation("nb", "<html><body>nb</body></html>");
        pages.AddTranslation("de-DE", "<html><body>de-DE</body></html>");
        pages.AddTranslation("de-AT", "<html><body>de-AT</body></html>");
        var provider = pages.CreateProvider();
        await using var body = new MemoryStream();
        var context = new DefaultHttpContext();
        context.Response.Body = body;
        context.Request.Headers.AcceptLanguage = header;

        await provider.WriteErrorPageAsync(context, WellKnownPageNames.NotAuthorized, StatusCodes.Status403Forbidden);

        Encoding.UTF8.GetString(body.ToArray()).ShouldEqual(a_page_directory.DefaultHtml);
        context.Response.Headers.ContainsKey(HeaderNames.ContentLanguage).ShouldBeFalse();
        context.Response.Headers.GetCommaSeparatedValues(HeaderNames.Vary).ShouldContainOnly(HeaderNames.AcceptLanguage);
    }
}
