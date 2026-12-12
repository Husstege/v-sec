// Checks for vsec-core-fixes/product-key/ (VsecKeyFile, ContextHandoff), run from tests/test_product_key.py.
//   unwrap <keys.json> <credential hex> <prf hex> <runtime|storage>   prints the secret as hex, or "null"
//   handoff <this dll> <context hex> <mode>                            starts `child` with the context; mode:
//                                                                      good | wrong-magic | extra | none
//   child                                                              prints sha256 of the received context or NO_HANDOFF
//   layout                                                             prints the webauthn.dll structure layout as JSON
//   authdata <hex>                                                     the "hmac-secret" output in authenticator data
//   enroll <dir> <labels,comma>                                        software keys: ProductKeyEnrollment writes
//                                                                      <dir>/vsec-keys.json and, for the test only,
//                                                                      <dir>/soft.json (key secrets, K_rt, C_st)
//   open <dir> <label|stranger> <runtime|storage|both> [no-uv]         ProductKeyOpener with that software key
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Vsec.ProductKey;

switch (args[0])
{
    case "unwrap":
    {
        var doc = VsecKeyFile.Parse(File.ReadAllText(args[1]));
        var purpose = args[4] == "runtime" ? VsecKeyFile.Purpose.Runtime : VsecKeyFile.Purpose.Storage;
        byte[]? s = VsecKeyFile.Unwrap(doc, Convert.FromHexString(args[2]), Convert.FromHexString(args[3]), purpose);
        Console.WriteLine(s is null ? "null" : Convert.ToHexString(s));
        break;
    }
    case "handoff":
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true };
        psi.ArgumentList.Add(args[1]);
        psi.ArgumentList.Add("child");
        byte[] ctx = Convert.FromHexString(args[2]);
        Process child;
        if (args[3] == "good")
            child = ContextHandoff.StartWithContext(psi, ctx);
        else if (args[3] == "none")
        {
            psi.UseShellExecute = false;
            psi.RedirectStandardInput = true;
            child = Process.Start(psi)!;
            child.StandardInput.Close();
        }
        else
        {
            psi.UseShellExecute = false;
            psi.RedirectStandardInput = true;
            child = Process.Start(psi)!;
            using var input = child.StandardInput.BaseStream;
            input.Write(args[3] == "wrong-magic" ? "VSECCTX0"u8 : "VSECCTX1"u8);
            input.Write(ctx);
            if (args[3] == "extra") input.WriteByte(0);
        }
        string output = child.StandardOutput.ReadToEnd().Trim();
        child.WaitForExit();
        Console.WriteLine(output);
        break;
    }
    case "layout":
    {
        var all = new SortedDictionary<string, object>(StringComparer.Ordinal);
        foreach (var (name, type) in VsecWebAuthn.LayoutTypes())
        {
            var fields = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (var f in type.GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public))
                fields[f.Name] = (int)Marshal.OffsetOf(type, f.Name);
            all[name] = new { size = Marshal.SizeOf(type), fields };
        }
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(all));
        break;
    }
    case "enroll":
    {
        string dir = args[1];
        var labels = args[2].Split(',');
        var keys = labels.Select(_ => new SoftKey()).ToList();
        var registrar = new SoftRegistrar(keys);
        using var e = ProductKeyEnrollment.Enroll(labels, registrar, null);
        File.WriteAllText(Path.Combine(dir, VsecKeyFile.FileName), e.KeyFileJson);
        File.WriteAllText(Path.Combine(dir, "soft.json"), System.Text.Json.JsonSerializer.Serialize(new
        {
            runtime = Convert.ToHexString(e.RuntimeKey), storage = Convert.ToHexString(e.StorageContext),
            keys = labels.Zip(keys, (l, k) => new { label = l, id = Convert.ToHexString(k.Id), uv = Convert.ToHexString(k.Uv), nouv = Convert.ToHexString(k.NoUv) }).ToList(),
        }));
        Console.WriteLine(registrar.Calls);
        break;
    }
    case "open":
    {
        string dir = args[1];
        using var soft = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "soft.json")));
        SoftKey key = new SoftKey();
        foreach (var k in soft.RootElement.GetProperty("keys").EnumerateArray())
            if (k.GetProperty("label").GetString() == args[2])
                key = new SoftKey(Convert.FromHexString(k.GetProperty("id").GetString()!), Convert.FromHexString(k.GetProperty("uv").GetString()!), Convert.FromHexString(k.GetProperty("nouv").GetString()!));
        bool uv = !(args.Length > 4 && args[4] == "no-uv");
        try
        {
            using var opened = ProductKeyOpener.Open(File.ReadAllText(Path.Combine(dir, VsecKeyFile.FileName)), new SoftPrfSource(key, uv),
                                                     args[3] != "storage", args[3] != "runtime");
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new
            {
                label = opened.Label,
                runtime = opened.RuntimeKey is null ? null : Convert.ToHexString(opened.RuntimeKey),
                storage = opened.StorageContext is null ? null : Convert.ToHexString(opened.StorageContext),
            }));
        }
        catch (ProductKeyException ex)
        {
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { error = ex.Message }));
        }
        break;
    }
    case "authdata":
    {
        bool? v = VsecWebAuthn.AuthDataHmacSecret(Convert.FromHexString(args[1]));
        Console.WriteLine(v is null ? "null" : v.Value ? "true" : "false");
        break;
    }
    case "child":
    {
        byte[]? ctx = ContextHandoff.Receive(TimeSpan.FromSeconds(10));
        Console.WriteLine(ctx is null ? "NO_HANDOFF" : Convert.ToHexString(SHA256.HashData(ctx)));
        break;
    }
}
