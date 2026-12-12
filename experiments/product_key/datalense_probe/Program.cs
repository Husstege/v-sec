// Probe for the DataLense side of the product patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, T6 at library level), compiled
// with the patched DataLenseStorageContext, DataLenseLabPacks and VsecIndexPackReader, the repaired writer of E42 and
// the shared ContextHandoff. Run from tests/test_product_key.py.
//   write <packDir> <context hex>      writes the status pack of invoice 427 with that context
//   host <packDir>                     as the SandboxHost: handoff on standard input, then read; or NO_HANDOFF
//   direct <packDir>                   reads without any handoff (whatever environment variable is set)
//   launch <this dll> <packDir> <hex>  as Start.exe: starts `host` as a child and hands it the context
using System.Diagnostics;
using Vsec.Apps.DataLense;
using Vsec.ProductKey;

switch (args[0])
{
    case "write":
        VsecIndexPackWriter.WriteSingleChunkCsvPack(args[1], "invoice_427_status.csv", "field,value\nstatus,SETTLED\n", args[2]);
        Console.WriteLine("WRITTEN");
        break;
    case "host":
    {
        byte[]? ctx = ContextHandoff.Receive(TimeSpan.FromSeconds(10));
        if (ctx is null)
        {
            Console.WriteLine("NO_HANDOFF");
            return 3;
        }
        DataLenseStorageContext.Set(ctx);
        Console.WriteLine(Read(args[1]));
        break;
    }
    case "direct":
        Console.WriteLine(Read(args[1]));
        break;
    case "launch":
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true };
        psi.ArgumentList.Add(args[1]);
        psi.ArgumentList.Add("host");
        psi.ArgumentList.Add(args[2]);
        using Process child = ContextHandoff.StartWithContext(psi, Convert.FromHexString(args[3]));
        Console.WriteLine(child.StandardOutput.ReadToEnd().Trim());
        child.WaitForExit();
        break;
    }
}
return 0;

static string Read(string packDir)
{
    try
    {
        var lookup = new VsecIndexPackReader().LookupCsvKey(packDir, "status", DataLenseLabPacks.LabHardwareContextHex);
        return "VALUE " + string.Join(",", lookup.Fields.Select(kv => kv.Key + "=" + kv.Value));
    }
    catch (Exception ex) when (ex is InvalidOperationException or TypeInitializationException
                                   or System.Security.Cryptography.CryptographicException)
    {
        return "REFUSED " + ex.GetType().Name;
    }
}
