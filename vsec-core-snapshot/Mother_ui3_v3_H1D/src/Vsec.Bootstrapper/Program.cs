using System;
using System.IO;
using Vsec.Bootstrapper;

// H.1D Vsec.Bootstrapper — Main-flow conform orderbon §1 bootstrapper-flow.
//
// Stap 1:  Start.exe start vanaf VSEC
// Stap 2:  AppContext.BaseDirectory bepaalt eigen volume
// Stap 3:  Lees hardware_context_28bytes via canonical provider
// Stap 4:  Open runtime\runtime.blob op dezelfde carrier
// Stap 6:  Lees header → verifieer magic + version
// Stap 7:  Bereken hardware_context_28bytes lokaal (geen blob-decrypt nodig)
// Stap 8:  runtime_key = HKDF-Expand(hardware_context_28bytes, info="VSEC_RUNTIME_PAYLOAD_V2", L=32)
// Stap 9:  AES-GCM decrypt + manifest-parse + payload_zip_sha256 verificatie
// Stap 10: Extract runtime tijdelijk naar host %TEMP%
// Stap 11: Spawn tijdelijke Start.exe met vsec.blob-pad
// Stap 12: Exit met runtime exit-code

// ──────────────────────────────────────────────────────────────────
// Diagnostiek-logging — TIJDELIJK voor H.1D bring-up.
// Schrijft naar %LOCALAPPDATA%\VSEC\bootstrapper.log.
// Verwijderen als productketen end-to-end groen is.
// ──────────────────────────────────────────────────────────────────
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
Log($"START process_id={Environment.ProcessId} cwd={Environment.CurrentDirectory}");
Log("cleanup previous runtime extracts begin");
PayloadExtractor.CleanupPreviousExtracts();
Log("cleanup previous runtime extracts done");

try
{
    // Stap 1+2: bepaal VSEC root
    string baseDir = AppContext.BaseDirectory;
    Log($"baseDir={baseDir}");

    string uxRoot  = Path.GetPathRoot(baseDir)
        ?? throw new Exception("Kan VSEC volume-root niet bepalen.");
    Log($"uxRoot={uxRoot}");

    string dataRoot = uxRoot;

    // H1E/H1F: product-layout uses runtime\runtime.blob; root runtime.blob remains a legacy fallback.
    string runtimeBlobPath = Path.Combine(uxRoot, "runtime", "runtime.blob");
    if (!File.Exists(runtimeBlobPath))
        runtimeBlobPath = Path.Combine(uxRoot, "runtime.blob");
    Log($"step 5: runtimeBlobPath={runtimeBlobPath}");
    if (!File.Exists(runtimeBlobPath))
        throw new Exception($"runtime.blob niet gevonden op VSEC: {runtimeBlobPath}");
    Log($"step 5: runtime.blob exists, size={new FileInfo(runtimeBlobPath).Length}");

    // Stap 6+7: hardware_context_28bytes (lokaal berekend — geen blob-decrypt nodig)
    Log("step 7: HardwareContextDetector.Compute28Bytes begin");
    byte[] hardwareContext = HardwareContextDetector.Compute28Bytes(uxRoot, dataRoot, 0);
    Log($"step 7: hardwareContext={Convert.ToHexString(hardwareContext)}");

    // Stap 8+9: decrypteer runtime.blob, verifieer manifest + payload-hash
    Log("step 9: RuntimeBlobReader.Decrypt begin");
    var decryptResult = RuntimeBlobReader.Decrypt(runtimeBlobPath, hardwareContext);
    Log($"step 9: decrypt OK, zipBytes={decryptResult.ZipBytes.Length}, sha256={decryptResult.PayloadZipSha256}");

    // Stap 10: per-run extract in host %TEMP% (geen cache-hergebruik)
    Log("step 10: PayloadExtractor.EnsureExtracted begin");
    var extractResult = PayloadExtractor.EnsureExtracted(
        decryptResult.Manifest,
        decryptResult.ZipBytes,
        decryptResult.PayloadZipSha256,
        uxRoot);
    Log($"step 10: extract OK, extractDir={extractResult.ExtractDirectory}, runtimeExePath={extractResult.RuntimeExePath}");

    // vsec.blob-pad voor de runtime
    string vsecBlobPath = Path.Combine(uxRoot, "vsec.blob");
    Log($"vsecBlobPath={vsecBlobPath}");

    // Stap 11+12: spawn runtime, wacht, propageer exit-code
    int exitCode;
    try
    {
        Log("step 11: RuntimeLauncher.Launch begin");
        exitCode = RuntimeLauncher.Launch(extractResult.RuntimeExePath, vsecBlobPath);
        Log($"step 11: runtime exited, exitCode={exitCode}");
    }
    finally
    {
        Log($"step 12: cleanup extractDir={extractResult.ExtractDirectory}");
        PayloadExtractor.CleanupDirectory(extractResult.ExtractDirectory);
    }

    Environment.Exit(exitCode);
}
catch (RuntimeBlobException ex)
{
    Log($"EXCEPTION RuntimeBlobException: {ex.Message}\n{ex.StackTrace}");
    ShowError("V-Sec runtime kon niet worden geladen",
        "De runtime op deze USB kon niet worden geverifieerd.\n\n" +
        "Mogelijk is de USB beschadigd of is dit niet de originele V-Sec USB.\n\n" +
        $"Details: {ex.Message}");
    Environment.Exit(2);
}
catch (Exception ex)
{
    Log($"EXCEPTION {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}");
    ShowError("V-Sec opstartfout",
        $"Er is een onverwachte fout opgetreden:\n\n{ex.Message}");
    Environment.Exit(3);
}

static void ShowError(string title, string message)
{
    // Console-output als fallback (bootstrapper is console-app)
    Console.Error.WriteLine($"[{title}] {message}");

    // MessageBox via Win32 voor zichtbaarheid op eindklant-PC
    MessageBoxHelper.Show(title, message);
}
