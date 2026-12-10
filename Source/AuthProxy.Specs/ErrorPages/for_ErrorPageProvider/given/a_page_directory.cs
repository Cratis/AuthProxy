// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using Microsoft.AspNetCore.Hosting;

namespace Cratis.AuthProxy.ErrorPages.for_ErrorPageProvider.given;

internal sealed class a_page_directory : IDisposable
{
    public const string DefaultHtml = "<html lang=\"en\"><head><base href=\"/_pages/\"></head><body>default</body></html>";

    readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("authproxy-pages-");

    public void AddDefaultPage() => WritePage(WellKnownPageNames.NotAuthorized, DefaultHtml);

    public void AddTranslation(string tag, string html) => WritePage($"not-authorized.{tag}.html", html);

    public ErrorPageProvider CreateProvider()
    {
        var options = Substitute.For<IOptionsMonitor<C.AuthProxy>>();
        options.CurrentValue.Returns(new C.AuthProxy { PagesPath = _root.FullName });
        var environment = Substitute.For<IWebHostEnvironment>();
        environment.ContentRootPath.Returns(_root.FullName);
        return new(environment, options);
    }

    public void Dispose() => _root.Delete(recursive: true);

    void WritePage(string name, string html) => File.WriteAllText(Path.Combine(_root.FullName, name), html);
}
