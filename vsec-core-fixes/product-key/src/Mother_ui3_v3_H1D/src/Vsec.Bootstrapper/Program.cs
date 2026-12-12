using System;
using System.Collections.Generic;
using System.IO;
using Vsec.Bootstrapper;
using Vsec.ProductKey;

// Vsec.Bootstrapper (Start.exe), product-key patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md).
//
// Stap 1+2: Start.exe start vanaf de stick; AppContext.BaseDirectory bepaalt het volume.
// Stap 3:   start\vsec-keys.json lezen; één sleutelvraag (PIN en aanraking) aan een van de geregistreerde sleutels.
//           Uit die ene prf-uitvoer worden alleen de geheimen uitgepakt die deze start nodig heeft:
//           K_rt (32 bytes) voor runtime\runtime.blob, C_st (28 bytes) voor de DataLense-opslag.
// Stap 4:   DataLense (als die op de stick staat en gevraagd is): als direct kindproces gestart; C_st gaat alleen via
//           de standaardinvoer van dat kind (ContextHandoff), niet via opdrachtregel, omgevingsvariabele of bestand.
// Stap 5:   runtime.blob ontsleutelen met K_rt (geen afleiding uit een vingerafdruk meer), K_rt wissen, runtime
//           uitpakken naar %TEMP%\VSEC\runtime-* en starten. De runtime krijgt C_st niet.
//
// Aanroep:  Start.exe                          runtime en, als die op de stick staat, DataLense
//           Start.exe --app runtime            alleen de runtime
//           Start.exe --app datalense [-- ...] alleen DataLense; alles na "--" gaat ongewijzigd naar DataLense
//                                              (bijvoorbeeld --headless-measure --out <pad>); de starter wacht dan
//                                              op DataLense en geeft zijn exitcode door.
//
// Het log %LOCALAPPDATA%\VSEC\bootstrapper.log bevat alleen stappen, nooit een context, sleutel of prf-uitvoer.

string logPath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    "VSEC",
    "bootstrapper.log");

try { Directory.CreateDirectory(Path.GetDirectoryName(logPath)!); } catch { }

void Log(string msg)
{
    try
    {
        string line = $"[{DateTime.Now:HH:mm:ss.fff}] {msg}{Environment.NewLine}";
        File.AppendAllText(logPath, line);
    }
    catch { /* never fail on logging */ }
}

Log("============================================================");
Log($"START process_id={Environment.ProcessId}");
PayloadExtractor.CleanupPreviousExtracts();

string app = "all";
var forwarded = new List<string>();
for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--")
    {
        for (int j = i + 1; j < args.Length; j++) forwarded.Add(args[j]);
        break;
    }
    if (args[i] == "--app" && i + 1 < args.Length)
        app = args[++i].ToLowerInvariant();
    else
    {
        ShowError("V-Sec opstartfout", "Onbekende optie: " + args[i]);
        Environment.Exit(64);
    }
}
if (app != "all" && app != "runtime" && app != "datalense")
{
    ShowError("V-Sec opstartfout", "Onbekende app: " + app);
    Environment.Exit(64);
}

try
{
    string baseDir = AppContext.BaseDirectory;
    string uxRoot = Path.GetPathRoot(baseDir)
        ?? throw new Exception("Kan VSEC volume-root niet bepalen.");

    bool dataLensePresent = File.Exists(DataLenseLauncher.AppPath(uxRoot));
    bool wantDataLense = app == "datalense" || (app == "all" && dataLensePresent);
    bool wantRuntime = app == "runtime" || app == "all";
    if (app == "datalense" && !dataLensePresent)
        throw new Exception("DataLense staat niet op deze stick.");

    string runtimeBlobPath = Path.Combine(uxRoot, "runtime", "runtime.blob");
    if (!File.Exists(runtimeBlobPath))
        runtimeBlobPath = Path.Combine(uxRoot, "runtime.blob");
    if (wantRuntime && !File.Exists(runtimeBlobPath))
        throw new Exception($"runtime.blob niet gevonden op VSEC: {runtimeBlobPath}");

    string keyFile = Path.Combine(uxRoot, "start", VsecKeyFile.FileName);
    if (!File.Exists(keyFile))
        throw new ProductKeyException("Deze stick heeft geen geregistreerde sleutels (start\\vsec-keys.json ontbreekt).");

    Log($"step 3: key request (runtime={wantRuntime}, datalense={wantDataLense})");
    using OpenedKeys keys = ProductKeyOpener.Open(File.ReadAllText(keyFile), new WindowsPrfSource(), wantRuntime, wantDataLense);
    Log($"step 3: key {keys.Label} answered, counter={keys.Counter}");

    System.Diagnostics.Process? dataLense = null;
    if (wantDataLense)
    {
        Log("step 4: DataLense start with handoff");
        dataLense = DataLenseLauncher.Start(uxRoot, keys.StorageContext!, forwarded);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(keys.StorageContext!);
    }

    if (!wantRuntime)
    {
        dataLense!.WaitForExit();
        Log($"step 4: DataLense exited, exitCode={dataLense.ExitCode}");
        Environment.Exit(dataLense.ExitCode);
    }

    Log("step 5: runtime.blob decrypt");
    var decryptResult = RuntimeBlobReader.Decrypt(runtimeBlobPath, keys.RuntimeKey!);
    System.Security.Cryptography.CryptographicOperations.ZeroMemory(keys.RuntimeKey!);
    Log($"step 5: decrypt OK, zipBytes={decryptResult.ZipBytes.Length}");

    var extractResult = PayloadExtractor.EnsureExtracted(
        decryptResult.Manifest,
        decryptResult.ZipBytes,
        decryptResult.PayloadZipSha256,
        uxRoot);
    Log("step 5: extract OK");

    string vsecBlobPath = Path.Combine(uxRoot, "vsec.blob");
    int exitCode;
    try
    {
        exitCode = RuntimeLauncher.Launch(extractResult.RuntimeExePath, vsecBlobPath);
        Log($"step 5: runtime exited, exitCode={exitCode}");
    }
    finally
    {
        PayloadExtractor.CleanupDirectory(extractResult.ExtractDirectory);
    }

    Environment.Exit(exitCode);
}
catch (ProductKeyException ex)
{
    Log($"EXCEPTION ProductKeyException: {ex.Message}");
    ShowError("V-Sec: sleutel", ex.Message);
    Environment.Exit(4);
}
catch (VsecWebAuthn.WebAuthnException ex)
{
    Log($"EXCEPTION WebAuthnException: {ex.Message}");
    ShowError("V-Sec: sleutel", "De sleutelvraag is niet gelukt (geannuleerd, verkeerde PIN of geen sleutel).\n\n" + ex.Message);
    Environment.Exit(4);
}
catch (RuntimeBlobException ex)
{
    Log($"EXCEPTION RuntimeBlobException: {ex.Message}");
    ShowError("V-Sec runtime kon niet worden geladen",
        "De runtime op deze USB kon niet worden geverifieerd.\n\n" +
        $"Details: {ex.Message}");
    Environment.Exit(2);
}
catch (Exception ex)
{
    Log($"EXCEPTION {ex.GetType().Name}: {ex.Message}");
    ShowError("V-Sec opstartfout",
        $"Er is een onverwachte fout opgetreden:\n\n{ex.Message}");
    Environment.Exit(3);
}

static void ShowError(string title, string message)
{
    Console.Error.WriteLine($"[{title}] {message}");
    MessageBoxHelper.Show(title, message);
}
