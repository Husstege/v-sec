// The stick's fingerprint as the unpatched code computes it, for the STICK observation of part A on the patched version
// (docs/PRODUCT_KEY_PATCH_PROTOCOL.md). Calls ProvisionEngine.ComputeHardwareContextHexForCarrier from a built
// Mother.Core.dll (the method is unchanged by the patch); writes the 56 hex characters to a file and prints only the
// SHA-256 of the 28 bytes, so that the value does not end up in a console log.
//   dotnet run -- <path to Mother.Core.dll> <stick root, e.g. J:\> <output file>
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;

string dll = Path.GetFullPath(args[0]), carrier = args[1], output = args[2];
string dir = Path.GetDirectoryName(dll)!;
AssemblyLoadContext.Default.Resolving += (ctx, name) =>
{
    string candidate = Path.Combine(dir, name.Name + ".dll");
    return File.Exists(candidate) ? ctx.LoadFromAssemblyPath(candidate) : null;
};
Assembly core = AssemblyLoadContext.Default.LoadFromAssemblyPath(dll);
Type engine = core.GetType("Mother.Core.Services.ProvisionEngine", throwOnError: true)!;
MethodInfo compute = engine.GetMethod("ComputeHardwareContextHexForCarrier", BindingFlags.Public | BindingFlags.Static)
    ?? throw new MissingMethodException("ComputeHardwareContextHexForCarrier");
string hex = (string)compute.Invoke(null, new object[] { carrier })!;
if (hex.Length != 56)
    throw new InvalidDataException($"expected 56 hex characters, got {hex.Length}");
File.WriteAllText(output, hex.ToUpperInvariant());
Console.WriteLine("written; SHA-256 of the 28 bytes: " + Convert.ToHexString(SHA256.HashData(Convert.FromHexString(hex))).ToLowerInvariant());
