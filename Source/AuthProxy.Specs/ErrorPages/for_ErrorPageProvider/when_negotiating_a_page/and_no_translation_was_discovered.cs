// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Text;
using Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.given;
using Microsoft.Net.Http.Headers;

namespace Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.when_negotiating_a_page;

public class and_no_translation_was_discovered : Specification
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task should_return_the_unchanged_response(bool add_translation_after_startup)
    {
        using var pages = new a_page_directory();
        pages.AddDefaultPage();
        var provider = pages.CreateProvider();
        if (add_translation_after_startup)
        {
            pages.AddTranslation("nb", "<html><body>nb</body></html>");
        }

        await using var body = new MemoryStream();
        var context = new DefaultHttpContext();
        context.Response.Body = body;
        context.Request.Headers.AcceptLanguage = "nb";

        await provider.WriteErrorPageAsync(context, WellKnownPageNames.NotAuthorized, StatusCodes.Status403Forbidden);

        body.ToArray().AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(a_page_directory.DefaultHtml)).ShouldBeTrue();
        context.Response.StatusCode.ShouldEqual(StatusCodes.Status403Forbidden);
        context.Response.ContentType.ShouldEqual("text/html; charset=utf-8");
        context.Response.Headers.ContainsKey(HeaderNames.ContentLanguage).ShouldBeFalse();
        context.Response.Headers.ContainsKey(HeaderNames.Vary).ShouldBeFalse();
    }
}
