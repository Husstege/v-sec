// The app side of the broker coupling (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, design 6, T7 and T8), and the secret scan
// of T2 and T8. Measurement code, not product code; it uses the product's key code (Vsec.ProductKey) and the patched
// DataLense reader unchanged.
//
//   ingest <lab root> --keys <vsec-keys.json> KEY     one key request (storage only), then every pack under the lab
//                                                     root is read with the storage context; each row goes to
//                                                     standard output as one JSON line {invoice, field, value}.
//                                                     Nothing is written to disk; the context never leaves memory.
//   scan --keys <vsec-keys.json> KEY <path>...        one key request (runtime and storage); every file under the
//                                                     paths is searched for K_rt, C_st and the prf output, as raw
//                                                     bytes, hex (any case, also as UTF-16) and base64. Output:
//                                                     the hits per file, never a secret.
//   check                                             the Windows WebAuthn API version (prf needs 6 or later)
//   probe-key <label>                                 one key, nothing on a stick: a registration with the three prf
//                                                     signals recorded separately, then two prf requests with one salt.
//                                                     Prints flags, counters, lengths and whether both outputs are
//                                                     equal; never an output itself. Three key requests.
//   provision <carrier> <cells.json> <runtime dir> <media tool dll> (--windows | --soft-enroll <soft.json out>)
//                                                     as the patched provisioner: registers keys A and B (four key
//                                                     requests), writes start\vsec-keys.json, runtime\runtime.blob
//                                                     with K_rt, the packs with C_st through the patched media tool
//                                                     (standard input, sealed manifest, opaque folder names) and the
//                                                     start script without context. Prints what was registered.
//   t1 <carrier> --keys <vsec-keys.json> KEY          T1: K_rt on the packs, C_st (and a pack key derived from it) on
//                                                     runtime.blob; plus the positive controls. Prints counts only.
//   observe <copy> [--candidate HEX56]...             T3: no key; every 56-hex string in the copy (ASCII or UTF-16),
//                                                     the given candidates and the fixed lab value are tried on every
//                                                     pack and on runtime.blob (old key derivation). Prints counts.
//   read-pack <pack dir>                              per-unit release (docs/UNIT_RELEASE_PROTOCOL.md): one context (hex)
//                                                     on standard input; prints the rows of that pack, or REFUSED.
//   count-open <lab>                                  contexts (hex) on standard input, one per line; prints per line
//                                                     the names of the pack folders it opens.
// KEY is --windows (Windows' WebAuthn dialog, PIN and touch) or --soft <soft.json> <label> (software keys, for the
// tests here).
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using Vsec.Apps.DataLense;
using Vsec.ProductKey;

try
{
    return args[0] switch
    {
        "ingest" => Ingest(args),
        "scan" => Scan(args),
        "check" => Check(),
        "probe-key" => ProbeKey(args[1]),
        "provision" => Provision(args),
        "t1" => T1(args),
        "observe" => Observe(args),
        "read-pack" => ReadPack(args[1]),
        "count-open" => CountOpen(args[1]),
        _ => Usage(),
    };
}
catch (Exception ex) when (ex is ProductKeyException or VsecWebAuthn.WebAuthnException)
{
    Console.Error.WriteLine("KEY_REFUSED " + ex.Message);
    return 4;
}

static int Usage()
{
    Console.Error.WriteLine("usage: ingest <lab root> --keys <file> KEY | scan --keys <file> KEY <path>...");
    return 64;
}

static (string Keys, IPrfSource Source, int Next) KeyArgs(string[] args, int at)
{
    if (args[at] != "--keys")
        throw new ArgumentException("--keys expected");
    string keys = args[at + 1];
    if (args[at + 2] == "--windows")
        return (keys, new RecordingSource(new WindowsPrfSource()), at + 3);
    if (args[at + 2] == "--soft")
    {
        using var soft = JsonDocument.Parse(File.ReadAllText(args[at + 3]));
        foreach (var k in soft.RootElement.GetProperty("keys").EnumerateArray())
            if (k.GetProperty("label").GetString() == args[at + 4])
                return (keys, new RecordingSource(new SoftPrfSource(new SoftKey(
                    Convert.FromHexString(k.GetProperty("id").GetString()!), Convert.FromHexString(k.GetProperty("uv").GetString()!),
                    Convert.FromHexString(k.GetProperty("nouv").GetString()!)), true)), at + 5);
        return (keys, new RecordingSource(new SoftPrfSource(new SoftKey(), true)), at + 5);    // an unregistered key
    }
    throw new ArgumentException("--windows or --soft expected");
}

static int Ingest(string[] args)
{
    string labRoot = args[1];
    var (keys, source, _) = KeyArgs(args, 2);
    using OpenedKeys opened = ProductKeyOpener.Open(File.ReadAllText(keys), source, runtime: false, storage: true);
    Console.Error.WriteLine($"key {opened.Label} answered, counter {opened.Counter}");
    string contextHex = Convert.ToHexString(opened.StorageContext!);
    var reader = new VsecIndexPackReader();
    int packs = 0, rows = 0, refused = 0;
    foreach (string dir in Directory.EnumerateDirectories(labRoot).OrderBy(d => d, StringComparer.Ordinal))
    {
        if (!File.Exists(Path.Combine(dir, "vsecmedia-manifest.blob")) && !File.Exists(Path.Combine(dir, "vsecmedia-manifest.json")))
            continue;
        packs++;
        try
        {
            foreach (var row in reader.ReadCsvRows(dir, 16, contextHex).Rows)
            {
                if (!row.TryGetValue("invoice", out string? invoice) || !row.TryGetValue("field", out string? field)
                    || !row.TryGetValue("value", out string? value))
                    continue;
                Console.Out.WriteLine(JsonSerializer.Serialize(new { invoice = int.Parse(invoice), field, value }));
                rows++;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException)
        {
            refused++;
        }
    }
    Console.Out.Flush();
    Console.Error.WriteLine($"packs {packs}, rows {rows}, refused {refused}");
    return 0;
}

static int Scan(string[] args)
{
    var (keys, source, next) = KeyArgs(args, 1);
    var secrets = new Dictionary<string, byte[]>();
    using (OpenedKeys opened = ProductKeyOpener.Open(File.ReadAllText(keys), (RecordingSource)source, runtime: true, storage: true))
    {
        secrets["K_rt"] = (byte[])opened.RuntimeKey!.Clone();
        secrets["C_st"] = (byte[])opened.StorageContext!.Clone();
    }
    secrets["prf"] = ((RecordingSource)source).LastOutput!;
    var needles = new List<(string Name, string Form, byte[] Bytes)>();
    foreach (var (name, value) in secrets)
    {
        needles.Add((name, "raw", value));
        needles.Add((name, "hex", Encoding.ASCII.GetBytes(Convert.ToHexString(value).ToLowerInvariant())));
        needles.Add((name, "base64", Encoding.ASCII.GetBytes(Convert.ToBase64String(value))));
        needles.Add((name, "hex-utf16", Encoding.Unicode.GetBytes(Convert.ToHexString(value))));
    }
    var hits = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
    int files = 0, unreadable = 0;
    long bytes = 0;
    foreach (string root in args.Skip(next))
    {
        IEnumerable<string> paths = File.Exists(root) ? new[] { root }
            : Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 })
            : Array.Empty<string>();
        foreach (string path in paths)
        {
            byte[] data;
            try { data = File.ReadAllBytes(path); }
            catch (Exception) { unreadable++; continue; }
            files++;
            bytes += data.LongLength;
            byte[] lower = Lower(data);
            foreach (var (name, form, needle) in needles)
                if (Contains(data, needle) || (form != "raw" && Contains(lower, Lower(needle))))
                    (hits.TryGetValue(path, out var list) ? list : hits[path] = new List<string>()).Add(name + ":" + form);
        }
    }
    foreach (var v in secrets.Values) CryptographicOperations.ZeroMemory(v);
    Console.Out.WriteLine(JsonSerializer.Serialize(new { files, bytes, unreadable, hit_files = hits.Count, hits }));
    return 0;
}

static int Check()
{
    try
    {
        int api = VsecWebAuthn.ApiVersion();
        Console.Out.WriteLine(JsonSerializer.Serialize(new { webauthn_api = api, prf_supported = api >= VsecWebAuthn.MinimumApiVersion }));
        return api >= VsecWebAuthn.MinimumApiVersion ? 0 : 5;
    }
    catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(new { webauthn_api = (int?)null, prf_supported = false }));
        return 5;
    }
}

static int ProbeKey(string label)
{
    var report = new Dictionary<string, object?> { ["label"] = label, ["phase"] = "registration" };
    int code = 0;
    try
    {
        report["webauthn_api"] = VsecWebAuthn.ApiVersion();
        var reg = VsecWebAuthn.Register(label, Array.Empty<byte[]>(), VsecWebAuthn.ForegroundWindow());
        report["registration"] = new
        {
            credential_id_bytes = reg.CredentialId.Length, flags = reg.Flags, counter = reg.Counter,
            user_verified = (reg.Flags & VsecWebAuthn.FlagUserVerified) != 0, windows_prf_enabled = reg.WindowsPrfEnabled,
            hmac_secret_extension = reg.HmacSecretExtension, registration_prf_bytes = reg.RegistrationPrfBytes,
            attestation_struct_version = reg.StructVersion,
        };
        byte[] salt = RandomNumberGenerator.GetBytes(32);
        report["phase"] = "first prf request";
        var first = VsecWebAuthn.Prf(new[] { (reg.CredentialId, salt) }, VsecWebAuthn.ForegroundWindow());
        report["prf_1"] = new
        {
            output_bytes = first.Output.Length, flags = first.Flags, counter = first.Counter,
            user_verified = (first.Flags & VsecWebAuthn.FlagUserVerified) != 0,
            same_credential = first.CredentialId.AsSpan().SequenceEqual(reg.CredentialId),
        };
        report["phase"] = "second prf request";
        var second = VsecWebAuthn.Prf(new[] { (reg.CredentialId, salt) }, VsecWebAuthn.ForegroundWindow());
        report["prf_2"] = new
        {
            output_bytes = second.Output.Length, flags = second.Flags, counter = second.Counter,
            same_output_as_first = CryptographicOperations.FixedTimeEquals(first.Output, second.Output),
        };
        CryptographicOperations.ZeroMemory(first.Output);
        CryptographicOperations.ZeroMemory(second.Output);
        report["phase"] = "complete";
    }
    catch (Exception ex)
    {
        report["error"] = ex.GetType().Name + ": " + ex.Message;
        code = 4;
    }
    Console.Out.WriteLine(JsonSerializer.Serialize(report));
    return code;
}

// The provisioner's steps for runtime.blob and DataLense (ProvisionEngine.cs, product-key patch), with the same code
// where it is shared (ProductKeyEnrollment, VsecKeyFile, the media tool) and the same formats where it is private
// (BuildRuntimeBlob, WriteDataLenseStartScript).
static int Provision(string[] args)
{
    string carrier = args[1], cellsPath = args[2], runtimeDir = args[3], mediaTool = args[4];
    if (Directory.Exists(Path.Combine(carrier, "start")) || Directory.Exists(Path.Combine(carrier, "DataLens"))
        || File.Exists(Path.Combine(carrier, "runtime", "runtime.blob")))
        throw new InvalidOperationException("the stick is not empty");
    IKeyRegistrar registrar;
    List<SoftKey>? softKeys = null;
    if (args[5] == "--windows")
        registrar = new WindowsKeyRegistrar();
    else if (args[5] == "--soft-enroll")
        registrar = new SoftRegistrar(softKeys = new List<SoftKey> { new(), new() });
    else
        throw new ArgumentException("--windows or --soft-enroll expected");
    using var keys = ProductKeyEnrollment.Enroll(new[] { "A", "B" }, registrar, m => Console.Error.WriteLine(m));
    Directory.CreateDirectory(Path.Combine(carrier, "start"));
    File.WriteAllText(Path.Combine(carrier, "start", VsecKeyFile.FileName), keys.KeyFileJson, new UTF8Encoding(false));
    if (softKeys is not null)
        File.WriteAllText(args[6], JsonSerializer.Serialize(new
        {
            keys = new[] { "A", "B" }.Zip(softKeys, (l, k) => new { label = l, id = Convert.ToHexString(k.Id), uv = Convert.ToHexString(k.Uv), nouv = Convert.ToHexString(k.NoUv) }).ToList(),
        }));

    Directory.CreateDirectory(Path.Combine(carrier, "runtime"));
    BuildRuntimeBlob(keys.RuntimeKey, runtimeDir, Path.Combine(carrier, "runtime", "runtime.blob"));

    string lab = Path.Combine(carrier, "DataLens", "runtime", "lab");
    Directory.CreateDirectory(lab);
    string contextHex = Convert.ToHexString(keys.StorageContext);
    string sources = Path.Combine(Path.GetTempPath(), "vsec-provision-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(sources);
    int packs = 0;
    try
    {
        using var cells = JsonDocument.Parse(File.ReadAllText(cellsPath));
        foreach (var c in cells.RootElement.EnumerateArray())
        {
            int invoice = c.GetProperty("invoice").GetInt32();
            string field = c.GetProperty("field").GetString()!, value = c.GetProperty("value").GetString()!;
            string src = Path.Combine(sources, $"invoice_{invoice}_{field}.csv");
            File.WriteAllText(src, $"invoice,field,value\n{invoice},{field},{value}\n");
            string pack = Path.Combine(lab, "vsec_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant());
            var psi = new System.Diagnostics.ProcessStartInfo("dotnet")
            {
                UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            foreach (string a in new[] { mediaTool, "pack-fast-v12", src, pack, "--hardware-context-stdin", "--seal-manifest", "--chunk-kb", "256" })
                psi.ArgumentList.Add(a);
            using var proc = System.Diagnostics.Process.Start(psi)!;
            var stdout = proc.StandardOutput.ReadToEndAsync();
            var stderr = proc.StandardError.ReadToEndAsync();
            proc.StandardInput.WriteLine(contextHex);
            proc.StandardInput.Close();
            proc.WaitForExit();
            File.Delete(src);
            if (proc.ExitCode != 0)
                throw new InvalidOperationException("media tool failed: " + (stdout.Result + stderr.Result).Replace(contextHex, "[context]", StringComparison.OrdinalIgnoreCase));
            packs++;
        }
    }
    finally
    {
        Directory.Delete(sources, recursive: true);
    }
    var script = new StringBuilder();          // WriteDataLenseStartScript of the patched provisioner
    script.AppendLine("@echo off");
    script.AppendLine("setlocal");
    script.AppendLine();
    script.AppendLine("set \"USB_ROOT=%~dp0..\"");
    script.AppendLine("start \"VSEC DataLense VSEC-only\" \"%USB_ROOT%\\Start.exe\" --app datalense");
    File.WriteAllText(Path.Combine(carrier, "start", "DataLense-VSEC-only.cmd"), script.ToString(), Encoding.ASCII);

    Console.Out.WriteLine(JsonSerializer.Serialize(new
    {
        packs,
        keys = keys.Keys.Select(k => new
        {
            label = k.Label, credential_id = Convert.ToHexString(k.Registration.CredentialId).ToLowerInvariant(),
            registration_flags = k.Registration.Flags, registration_counter = k.Registration.Counter,
            windows_prf_enabled = k.Registration.WindowsPrfEnabled, hmac_secret_extension = k.Registration.HmacSecretExtension,
            registration_prf_bytes = k.Registration.RegistrationPrfBytes, attestation_struct_version = k.Registration.StructVersion,
            prf_flags = k.Flags, prf_counter = k.Counter,
        }),
    }));
    return 0;
}

// ProvisionEngine.BuildRuntimeBlob (product-key patch): header "VSECRUNT", version 1, nonce at 16; AES-256-GCM with
// K_rt over uint32 manifest length || manifest JSON || zip of the runtime folder. The baseline manifest of the real
// runtime (RuntimeBaselineManifest.Ensure) is not part of the test runtime.
static void BuildRuntimeBlob(byte[] runtimeKey, string publishDir, string outputBlobPath)
{
    var perFile = new SortedDictionary<string, string>(StringComparer.Ordinal);
    byte[] zipBytes;
    using (var ms = new MemoryStream())
    {
        using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            string[] files = Directory.GetFiles(publishDir, "*", SearchOption.AllDirectories);
            Array.Sort(files, StringComparer.Ordinal);
            foreach (string file in files)
            {
                string rel = Path.GetRelativePath(publishDir, file).Replace(Path.DirectorySeparatorChar, '/');
                byte[] fileBytes = File.ReadAllBytes(file);
                perFile[rel] = Convert.ToHexString(SHA256.HashData(fileBytes)).ToLowerInvariant();
                using var es = zip.CreateEntry(rel, System.IO.Compression.CompressionLevel.Optimal).Open();
                es.Write(fileBytes);
            }
        }
        zipBytes = ms.ToArray();
    }
    byte[] manifest = JsonSerializer.SerializeToUtf8Bytes(new
    {
        manifest_version = 1, runtime_version = "product-key-test", payload_zip_sha256 = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant(),
        payload_zip_length = (long)zipBytes.Length, per_file_sha256 = perFile, created_by_mother_build = "product-key acceptance",
        minimum_bootstrapper_version = "1.0.0", created_at_utc = DateTime.UtcNow.ToString("O"),
    });
    byte[] plaintext = new byte[4 + manifest.Length + zipBytes.Length];
    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(0, 4), (uint)manifest.Length);
    Buffer.BlockCopy(manifest, 0, plaintext, 4, manifest.Length);
    Buffer.BlockCopy(zipBytes, 0, plaintext, 4 + manifest.Length, zipBytes.Length);
    byte[] nonce = RandomNumberGenerator.GetBytes(12);
    byte[] ciphertext = new byte[plaintext.Length], tag = new byte[16];
    using (var aes = new AesGcm(runtimeKey, 16))
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
    CryptographicOperations.ZeroMemory(plaintext);
    using var output = new FileStream(outputBlobPath, FileMode.Create, FileAccess.Write);
    output.Write(Encoding.ASCII.GetBytes("VSECRUNT"));
    output.Write(new byte[] { 1, 0, 0, 0 });
    output.Write(new byte[4]);
    output.Write(nonce);
    output.Write(new byte[4]);
    output.Write(ciphertext);
    output.Write(tag);
}

static bool RuntimeOpens(string blobPath, byte[] key32)
{
    byte[] blob = File.ReadAllBytes(blobPath);
    if (blob.Length < 48 || key32.Length != 32) return false;
    byte[] plain = new byte[blob.Length - 48];
    try
    {
        using var aes = new AesGcm(key32, 16);
        aes.Decrypt(blob.AsSpan(16, 12), blob.AsSpan(32, blob.Length - 48), blob.AsSpan(blob.Length - 16), plain);
        return true;
    }
    catch (CryptographicException)
    {
        return false;
    }
    finally
    {
        CryptographicOperations.ZeroMemory(plain);
    }
}

// The key the old starter derived from a 28-byte context (RuntimeBlobReader before the patch).
static byte[] OldRuntimeKey(byte[] context28) =>
    HKDF.DeriveKey(HashAlgorithmName.SHA256, context28, 32, Array.Empty<byte>(), Encoding.UTF8.GetBytes("VSEC_RUNTIME_PAYLOAD_V2"));

static List<string> PackDirs(string lab) => Directory.Exists(lab)
    ? Directory.EnumerateDirectories(lab).Where(d => File.Exists(Path.Combine(d, "vsecmedia-manifest.blob")) || File.Exists(Path.Combine(d, "vsecmedia-manifest.json")))
        .OrderBy(d => d, StringComparer.Ordinal).ToList()
    : new List<string>();

static int PacksOpened(List<string> packs, byte[] context28)
{
    string hex = Convert.ToHexString(context28);
    var reader = new VsecIndexPackReader();
    int opened = 0;
    foreach (string dir in packs)
    {
        try
        {
            if (reader.ReadCsvRows(dir, 4, hex).Rows.Count > 0) opened++;
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException or FormatException or JsonException)
        {
        }
    }
    return opened;
}

static int T1(string[] args)
{
    string carrier = args[1];
    var (keys, source, _) = KeyArgs(args, 2);
    using OpenedKeys opened = ProductKeyOpener.Open(File.ReadAllText(keys), source, runtime: true, storage: true);
    var packs = PackDirs(Path.Combine(carrier, "DataLens", "runtime", "lab"));
    string blob = Path.Combine(carrier, "runtime", "runtime.blob");
    byte[] krt = opened.RuntimeKey!, cst = opened.StorageContext!;
    // A pack key as the reader derives it from C_st: HKDF(salt = salt root of a chunk container, C_st, "VSEC_VAULT_V2").
    string firstChunk = Directory.EnumerateFiles(Path.Combine(packs[0], "chunks")).First();
    byte[] saltRoot = File.ReadAllBytes(firstChunk).AsSpan(28, 32).ToArray();
    byte[] packKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, cst, 32, saltRoot, Encoding.ASCII.GetBytes("VSEC_VAULT_V2"));
    byte[] cstPadded = new byte[32];
    cst.CopyTo(cstPadded, 0);
    var result = new
    {
        packs = packs.Count,
        krt_on_packs = PacksOpened(packs, krt[..28]),
        krt_tail_on_packs = PacksOpened(packs, krt[4..]),
        cst_old_derivation_on_runtime = RuntimeOpens(blob, OldRuntimeKey(cst)),
        cst_zero_padded_on_runtime = RuntimeOpens(blob, cstPadded),
        pack_key_on_runtime = RuntimeOpens(blob, packKey),
        control_krt_on_runtime = RuntimeOpens(blob, krt),
        control_cst_on_packs = PacksOpened(packs, cst),
    };
    CryptographicOperations.ZeroMemory(packKey);
    CryptographicOperations.ZeroMemory(cstPadded);
    Console.Out.WriteLine(JsonSerializer.Serialize(result));
    return 0;
}

static int Observe(string[] args)
{
    string copy = args[1];
    var given = new List<string>();
    for (int i = 2; i + 1 < args.Length; i += 2)
        if (args[i] == "--candidate") given.Add(args[i + 1].ToUpperInvariant());
    const string LabValue = "E0D55EA5749C19B0E9DC0164CFBC6B0E628D4A47E4A9BE2200000000";   // DataLenseLabPacks before the patch
    var found = new HashSet<string>(StringComparer.Ordinal);
    var hex56 = new System.Text.RegularExpressions.Regex("(?<![0-9A-Fa-f])[0-9A-Fa-f]{56}(?![0-9A-Fa-f])");
    int files = 0;
    foreach (string path in Directory.EnumerateFiles(copy, "*", SearchOption.AllDirectories))
    {
        byte[] data = File.ReadAllBytes(path);
        files++;
        foreach (string text in new[] { Encoding.ASCII.GetString(data), Encoding.Unicode.GetString(data) })
            foreach (System.Text.RegularExpressions.Match m in hex56.Matches(text))
                found.Add(m.Value.ToUpperInvariant());
    }
    var candidates = new SortedSet<string>(found, StringComparer.Ordinal);
    candidates.UnionWith(given);
    candidates.Add(LabValue);
    string labInCopy = Path.Combine(copy, "DataLens", "runtime", "lab");
    var packs = PackDirs(Directory.Exists(labInCopy) ? labInCopy : copy);       // a copy of the whole stick, or of the packs only
    string blob = Path.Combine(copy, "runtime", "runtime.blob");
    int bestPacks = 0, runtimeOpened = 0, contextsOpening = 0;
    foreach (string c in candidates)
    {
        byte[] ctx = Convert.FromHexString(c);
        int n = PacksOpened(packs, ctx);
        bool rt = File.Exists(blob) && RuntimeOpens(blob, OldRuntimeKey(ctx));
        bestPacks = Math.Max(bestPacks, n);
        if (rt) runtimeOpened++;
        if (n > 0 || rt) contextsOpening++;
    }
    Console.Out.WriteLine(JsonSerializer.Serialize(new
    {
        files, packs = packs.Count, candidates_in_copy = found.Count, candidates_given = given.Count,
        candidates_tried = candidates.Count, candidates_that_open_something = contextsOpening,
        most_packs_opened = bestPacks, runtime_present = File.Exists(blob), runtime_opened = runtimeOpened > 0,
    }));
    return 0;
}

static int ReadPack(string packDir)
{
    string hex = (Console.In.ReadLine() ?? "").Trim();
    try
    {
        var rows = new VsecIndexPackReader().ReadCsvRows(packDir, 16, hex).Rows;
        Console.Out.WriteLine(JsonSerializer.Serialize(rows));
        return 0;
    }
    catch (Exception ex) when (ex is InvalidOperationException or CryptographicException or FormatException or JsonException)
    {
        Console.Out.WriteLine("REFUSED");
        return 3;
    }
}

static int CountOpen(string lab)
{
    var packs = PackDirs(lab);
    var reader = new VsecIndexPackReader();
    string? line;
    while ((line = Console.In.ReadLine()) is not null)
    {
        string hex = line.Trim();
        if (hex.Length == 0) continue;
        var opened = new List<string>();
        foreach (string dir in packs)
        {
            try
            {
                if (reader.ReadCsvRows(dir, 4, hex).Rows.Count > 0) opened.Add(Path.GetFileName(dir));
            }
            catch (Exception ex) when (ex is InvalidOperationException or CryptographicException or FormatException or JsonException)
            {
            }
        }
        Console.Out.WriteLine(JsonSerializer.Serialize(opened));
    }
    return 0;
}

static byte[] Lower(byte[] b)
{
    var r = (byte[])b.Clone();
    for (int i = 0; i < r.Length; i++) if (r[i] >= (byte)'A' && r[i] <= (byte)'Z') r[i] += 32;
    return r;
}

static bool Contains(byte[] haystack, byte[] needle) => haystack.AsSpan().IndexOf(needle) >= 0;

// Keeps the last prf output, so that scan can search for it too (it is the input of both key-encryption keys).
sealed class RecordingSource(IPrfSource inner) : IPrfSource
{
    public byte[]? LastOutput { get; private set; }
    public VsecWebAuthn.PrfResult Evaluate(IReadOnlyList<(byte[] CredentialId, byte[] Salt)> allowed)
    {
        var r = inner.Evaluate(allowed);
        LastOutput = (byte[])r.Output.Clone();
        return r;
    }
}
