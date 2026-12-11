using System;
using System.Collections.Generic;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;
using ICSharpCode.Decompiler.TypeSystem;

// Minimal ilspycmd-compatible front end: `shim [-t Type] assembly` writes C# to
// stdout. Built against the latest ICSharpCode.Decompiler on .NET 10 because the
// upstream 11.x apphost requires glibc 2.38 and this image ships Debian 12.
if (args.Length == 1 && (args[0] == "--version" || args[0] == "-v"))
{
    Console.WriteLine("ilspycmd (ICSharpCode.Decompiler 11.2.0.10050)");
    return 0;
}

string? type = null;
var rest = new List<string>();
for (var i = 0; i < args.Length; i++)
{
    if ((args[i] == "-t" || args[i] == "--type") && i + 1 < args.Length)
    {
        type = args[++i];
    }
    else
    {
        rest.Add(args[i]);
    }
}
if (rest.Count == 0)
{
    Console.Error.WriteLine("usage: ilspycmd [-t Type] assembly");
    return 2;
}

var path = rest[^1];
try
{
    var resolver = new UniversalAssemblyResolver(path, false, null);
    var decompiler = new CSharpDecompiler(path, resolver, new DecompilerSettings());
    Console.Write(
        type is null
            ? decompiler.DecompileWholeModuleAsString()
            : decompiler.DecompileTypeAsString(new FullTypeName(type))
    );
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"ilspycmd: {ex.Message}");
    return 1;
}
