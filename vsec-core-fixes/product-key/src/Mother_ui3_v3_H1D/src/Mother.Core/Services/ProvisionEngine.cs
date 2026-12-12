using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using System.Text.Json;
using Mother.Core.Models;
using Vsec.Runtime;
using Vsec.ProductKey;

namespace Mother.Core.Services
{
    public class ProvisionEngine
    {
        private const string ScreenerDataRootName = "screener";
        private const string DataLenseDataRootName = "DataLens";
        private const string NotaryDataRootName = "Notary";
        private const string LegacyScreenerDataRootName = "VSEC_DATABLOB_SCREENER_v0_1";
        private const string DataLenseSourceHardwareContextHex = "E0D55EA5749C19B0E9DC0164CFBC6B0E628D4A47E4A9BE2200000000";
        private const int DataLenseFullDatabaseChunkMb = 16;

        // Product-key patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md): the keys registered on every Master carrier, and how
        // they are asked (Windows' WebAuthn dialog; a test can put a software registrar here).
        public static IReadOnlyList<string> ProductKeyLabels { get; set; } = new[] { "A", "B" };
        public static IKeyRegistrar ProductKeyRegistrar { get; set; } = new WindowsKeyRegistrar();
        private const string DataLenseFullCustomersSourcePath = @"T:\DataLense\TelNova_v03\klanten\telnova_customers.parquet";
        private const string DataLenseFullInvoicesSourcePath = @"T:\DataLense\TelNova_v03\facturen\telnova_factuurregels.parquet";
        private const string DataLenseIndexed8SourceRoot = @"D:\VSEC_DATALENSE_INDEXED8_WORK";
        private const string DataLenseIndexed8SourceRootName = "VSEC_DATALENSE_INDEXED8_WORK";
        private static readonly string[] ScreenerMediaPackRelativeParts = { "media", "screener", "4k" };
        private const string LegacyScreenerMediaPackName = "VSEC_WINDOW_TEST_4K_80MB";

        private readonly DiskProvisionService _diskService = new();

        public void Run(ProvisionRequest request, Action<string>? progress = null)
        {
            if (request.Profile == null)
                throw new InvalidOperationException("ProvisionRequest.Profile is required.");

            foreach (int disk in request.DiskNumbers)
            {
                ProvisionedRoots roots = _diskService.ProvisionDisk(disk, request.Profile, progress);
                WritePayload(disk, roots.UxRoot, roots.DataRoot, request.Profile, request, progress);
                Validate(roots.UxRoot, roots.DataRoot, request.Profile);
            }
        }

        public void UpdateExistingCarrier(
            string carrierRoot,
            ProvisionProfile profile,
            string demoVaultPin = "",
            string demoVaultPublicPin = "",
            Action<string>? progress = null)
        {
            if (profile == null)
                throw new ArgumentNullException(nameof(profile));

            carrierRoot = NormalizeCarrierRoot(carrierRoot);
            if (!Directory.Exists(carrierRoot))
                throw new InvalidOperationException("Carrier root not found: " + carrierRoot);

            var request = new ProvisionRequest
            {
                Profile = profile,
                BatchMode = false,
                DemoVaultPin = demoVaultPin ?? string.Empty,
                DemoVaultPublicPin = demoVaultPublicPin ?? string.Empty
            };

            progress?.Invoke("[Update] Updating existing Master carrier without formatting.");
            progress?.Invoke("[Update] Heavy 4K media data on the USB is preserved; app catalogs/runtimes are refreshed.");
            VerifyExistingDemoScreenerCarrierData(carrierRoot, profile, progress);
            WritePayload(
                diskNumber: -1,
                uxRoot: carrierRoot,
                dataRoot: carrierRoot,
                profile: profile,
                request: request,
                progress: progress,
                rebuildScreenerLargeMedia: false,
                updateScreenerDataBlob: true);
            Validate(carrierRoot, carrierRoot, profile);
            progress?.Invoke("[Update] Existing carrier refreshed.");
        }

        public void RebuildExistingCarrierScreenerMedia(string carrierRoot, ProvisionProfile profile, Action<string>? progress = null)
        {
            if (profile == null)
                throw new ArgumentNullException(nameof(profile));

            carrierRoot = NormalizeCarrierRoot(carrierRoot);
            if (!Directory.Exists(carrierRoot))
                throw new InvalidOperationException("Carrier root not found: " + carrierRoot);

            if (!IsDemoOpenProfile(profile) || !ShouldWriteDemoApp(profile.BaselineApps, "VSEC-Screener"))
                throw new InvalidOperationException("4K media rebuild is only available for Demo-Open VSEC-Screener carriers.");

            string repoRoot = FindRepoRoot();
            string payloadDir = Path.Combine(@"C:\vsec5\TESTMAP", "Screener_usb_payload_WORK");
            string hardwareContextHex = Convert.ToHexString(ComputeHardwareContextForDisk(carrierRoot));

            progress?.Invoke("[Media] Rebuilding 4K media chunks for this carrier. This is the deliberate one-time heavy step.");
            BuildScreenerFourKMediaMap(carrierRoot, payloadDir, repoRoot, hardwareContextHex, progress);
            VerifyScreenerFourKMediaMapPresent(carrierRoot, progress);
            progress?.Invoke("[Media] 4K media chunks are now bound to this carrier.");
        }

        private void WritePayload(
            int diskNumber,
            string uxRoot,
            string dataRoot,
            ProvisionProfile profile,
            ProvisionRequest request,
            Action<string>? progress,
            bool rebuildScreenerLargeMedia = true,
            bool updateScreenerDataBlob = true)
        {
            Directory.CreateDirectory(uxRoot);
            Directory.CreateDirectory(dataRoot);

            string repoRoot = FindRepoRoot();
            bool isMasterRole = IsMasterRole(profile.Role);

            if (isMasterRole)
                EnsureMasterReleaseArtifacts(repoRoot, progress);

            string launcherBaseName = GetLauncherBaseName(profile.Role);
            CopyLauncherExe(uxRoot, launcherBaseName, repoRoot);
            WriteAutorun(uxRoot);

            string provisionJson = BuildProvisionJson(profile);
            string blobPath = Path.Combine(uxRoot, GetBlobFileName(profile.Role));

            BuildRealBlob(diskNumber, uxRoot, provisionJson, profile.Role, blobPath, request);

            if (isMasterRole)
            {
                // Product-key patch: two random secrets, the runtime key K_rt and the storage context C_st, wrapped for
                // each registered key in start\vsec-keys.json. runtime.blob is encrypted with K_rt, the DataLense packs
                // with C_st; neither is derived from the stick or written anywhere in the clear.
                using ProductKeyEnrollment productKeys = ProductKeyEnrollment.Enroll(ProductKeyLabels, ProductKeyRegistrar, progress);
                WriteProductKeyFile(uxRoot, productKeys.KeyFileJson);

                TryBuildRuntimeBlob(diskNumber, uxRoot, uxRoot, profile, repoRoot, productKeys.RuntimeKey);
                EnsureDemoProductFolders(uxRoot, profile);
                if (updateScreenerDataBlob)
                {
                    TryBuildDemoScreenerDataBlob(uxRoot, profile, repoRoot, progress, rebuildScreenerLargeMedia);
                }
                else if (IsDemoOpenProfile(profile) && ShouldWriteDemoApp(profile.BaselineApps, "VSEC-Screener"))
                {
                    progress?.Invoke("[Update] Existing VSEC-Screener data.blob preserved.");
                    PackageScreenerToolingOnCarrier(uxRoot, repoRoot, progress);
                }

                TryBuildDemoDataLensePayload(uxRoot, profile, repoRoot, progress, productKeys.StorageContext);
                TryBuildDemoNotaryPayload(uxRoot, profile, repoRoot, progress);
                TryBuildDemoVaultPayload(uxRoot, profile, request, progress);
            }
        }

        private static void WriteProductKeyFile(string carrierRoot, string keyFileJson)
        {
            string startRoot = Path.Combine(carrierRoot, "start");
            Directory.CreateDirectory(startRoot);
            File.WriteAllText(Path.Combine(startRoot, VsecKeyFile.FileName), keyFileJson, new UTF8Encoding(false));
        }

        private static void EnsureDemoProductFolders(string carrierRoot, ProvisionProfile profile)
        {
            if (!IsDemoOpenProfile(profile))
                return;

            Directory.CreateDirectory(Path.Combine(carrierRoot, ScreenerDataRootName));
            Directory.CreateDirectory(Path.Combine(carrierRoot, DataLenseDataRootName));
            Directory.CreateDirectory(Path.Combine(carrierRoot, NotaryDataRootName));
            Directory.CreateDirectory(DemoVaultBlobService.GetVaultRoot(carrierRoot));
        }

        private static void TryBuildDemoNotaryPayload(
            string carrierRoot,
            ProvisionProfile profile,
            string repoRoot,
            Action<string>? progress)
        {
            if (!IsDemoOpenProfile(profile) || !ShouldWriteDemoApp(profile.BaselineApps, "VSEC-Notary"))
                return;

            string notaryRoot = Path.Combine(carrierRoot, NotaryDataRootName);
            string stagingRoot = Path.Combine(Path.GetTempPath(), "vsec-notary-note-" + Guid.NewGuid().ToString("N"));
            string appRoot = Path.Combine(stagingRoot, "app");

            PrepareEmptyProductOutput(carrierRoot, notaryRoot, NotaryDataRootName, "[Update] Replacing existing VSEC-Notary note.blob payload.", progress);
            Directory.CreateDirectory(notaryRoot);
            Directory.CreateDirectory(appRoot);

            string sandboxProject = Path.Combine(
                @"C:\vsec5\VSEC_APPS",
                "VSEC-Notary-ContainerDemo-SandboxHost",
                "Vsec.Apps.Notary.SandboxHost.csproj");

            if (!File.Exists(sandboxProject))
                throw new InvalidOperationException("Notary SandboxHost project not found: " + sandboxProject);

            try
            {
                progress?.Invoke("[Provision] Publishing latest VSEC-Notary app into VSEC staging.");
                RunProcess(
                    "dotnet",
                    "publish "
                    + Quote(sandboxProject)
                    + " -c Debug -r win-x64 --self-contained -o "
                    + Quote(appRoot)
                    + " -v:minimal");

                string sourceExe = Path.Combine(appRoot, "Notary.exe");
                if (!File.Exists(sourceExe))
                    throw new InvalidOperationException("Published Notary SandboxHost exe not found: " + sourceExe);

                CopyNotaryRegistryTokensIntoAppPayload(appRoot, progress);
                RemoveDebugMetadata(appRoot);

                string builderDll = EnsureContainerBuilderBuilt(FindContainerBuilderProject(repoRoot));
                string noteBlob = Path.Combine(notaryRoot, "note.blob");
                string hardwareContextHex = Convert.ToHexString(ComputeHardwareContextForDisk(carrierRoot));
                RunProcess(
                    "dotnet",
                    Quote(builderDll)
                    + " --build-v12 "
                    + Quote(appRoot)
                    + " "
                    + Quote(noteBlob)
                    + " --hardware-context "
                    + hardwareContextHex);
            }
            finally
            {
                if (Directory.Exists(stagingRoot))
                    Directory.Delete(stagingRoot, recursive: true);
            }

            WriteNotaryStartScripts(carrierRoot);
            progress?.Invoke("[Provision] VSEC-Notary note.blob ready on carrier.");
        }

        private static void CopyNotaryRegistryTokensIntoAppPayload(string appRoot, Action<string>? progress)
        {
            string tokenRoot = Path.Combine(@"C:\vsec5\VSEC_APPS", "VSEC-Notary-ContainerDemo");
            string[] tokenFileNames =
            {
                "s33-secret-registry-token.local.txt",
                "s33-audit-registry-token.local.txt"
            };

            int copied = 0;
            foreach (string tokenFileName in tokenFileNames)
            {
                string sourcePath = Path.Combine(tokenRoot, tokenFileName);
                if (!File.Exists(sourcePath))
                    continue;

                File.Copy(sourcePath, Path.Combine(appRoot, tokenFileName), overwrite: true);
                copied++;
            }

            if (copied > 0)
                progress?.Invoke("[Provision] VSEC-Notary s33 registry token(s) packed into carrier-bound note.blob.");
        }

        private static void RemoveDebugMetadata(string root)
        {
            foreach (string file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                string extension = Path.GetExtension(file);
                if (string.Equals(extension, ".pdb", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(extension, ".xml", StringComparison.OrdinalIgnoreCase))
                {
                    File.Delete(file);
                }
            }
        }

        private static void WriteNotaryStartScripts(string carrierRoot)
        {
            string startRoot = Path.Combine(carrierRoot, "start");
            Directory.CreateDirectory(startRoot);

            var fromStart = new StringBuilder();
            fromStart.AppendLine("@echo off");
            fromStart.AppendLine("setlocal");
            fromStart.AppendLine("set \"USB_ROOT=%~dp0..\"");
            fromStart.AppendLine("start \"VSEC Master\" \"%USB_ROOT%\\Start.exe\"");

            File.WriteAllText(
                Path.Combine(startRoot, "Notary-VSEC-only.cmd"),
                fromStart.ToString(),
                Encoding.ASCII);

            var fromNotary = new StringBuilder();
            fromNotary.AppendLine("@echo off");
            fromNotary.AppendLine("setlocal");
            fromNotary.AppendLine("set \"NOTARY_ROOT=%~dp0\"");
            fromNotary.AppendLine("start \"VSEC Master\" \"%NOTARY_ROOT%..\\Start.exe\"");

            File.WriteAllText(
                Path.Combine(carrierRoot, NotaryDataRootName, "Start-Notary.cmd"),
                fromNotary.ToString(),
                Encoding.ASCII);
        }

        private static void PrepareEmptyProductOutput(
            string carrierRoot,
            string outputRoot,
            string expectedDirectoryName,
            string progressMessage,
            Action<string>? progress)
        {
            string carrierFullPath = Path.GetFullPath(carrierRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            string outputFullPath = Path.GetFullPath(outputRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (!outputFullPath.StartsWith(carrierFullPath, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to clear payload outside carrier root: " + outputRoot);

            if (!string.Equals(Path.GetFileName(outputFullPath), expectedDirectoryName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to clear unexpected payload directory: " + outputRoot);

            if (!Directory.Exists(outputRoot))
                return;

            progress?.Invoke(progressMessage);
            Directory.Delete(outputRoot, recursive: true);
        }

        private static void TryBuildDemoVaultPayload(
            string carrierRoot,
            ProvisionProfile profile,
            ProvisionRequest request,
            Action<string>? progress)
        {
            if (!IsDemoOpenProfile(profile) || !ShouldWriteDemoApp(profile.BaselineApps, "VSEC-Vault"))
                return;

            if (string.IsNullOrWhiteSpace(request.DemoVaultPin) || string.IsNullOrWhiteSpace(request.DemoVaultPublicPin))
                throw new InvalidOperationException("VSEC-Vault selected but demo vault PINs were not provided.");

            DemoVaultBlobService.EnsureSeeded(carrierRoot, request.DemoVaultPin);
            DemoVaultBlobService.EnsurePublicSeeded(carrierRoot, request.DemoVaultPublicPin);
            CopyLatestVaultApp(Path.Combine(DemoVaultBlobService.GetVaultRoot(carrierRoot), "app"), progress);
            progress?.Invoke("[Provision] VSEC Vault vault.blob ready on carrier.");
        }

        private static void CopyLatestVaultApp(string appRoot, Action<string>? progress)
        {
            string sandboxProject = Path.Combine(
                @"C:\vsec5\VSEC_APPS",
                "VSEC-Vault-SandboxHost",
                "Vsec.Apps.Vault.SandboxHost.csproj");

            if (!File.Exists(sandboxProject))
                throw new InvalidOperationException("Vault SandboxHost project not found: " + sandboxProject);

            if (Directory.Exists(appRoot))
                Directory.Delete(appRoot, recursive: true);
            Directory.CreateDirectory(appRoot);

            progress?.Invoke("[Provision] Publishing latest VSEC-Vault SandboxHost payload...");
            RunProcess(
                "dotnet",
                "publish "
                + Quote(sandboxProject)
                + " -c Debug -r win-x64 --self-contained -o "
                + Quote(appRoot)
                + " -v:minimal");

            string sourceExe = Path.Combine(appRoot, "Vsec.Apps.Vault.SandboxHost.exe");
            if (!File.Exists(sourceExe))
                throw new InvalidOperationException("Published Vault SandboxHost exe not found: " + sourceExe);

            RemoveDebugMetadata(appRoot);
        }

        private static void VerifyExistingDemoScreenerCarrierData(string carrierRoot, ProvisionProfile profile, Action<string>? progress)
        {
            if (!IsDemoOpenProfile(profile) || !ShouldWriteDemoApp(profile.BaselineApps, "VSEC-Screener"))
                return;

            VerifyScreenerDataBlobPresent(carrierRoot, progress);
            VerifyScreenerFourKMediaMapPresent(carrierRoot, progress);
        }

        private static void VerifyScreenerDataBlobPresent(string carrierRoot, Action<string>? progress)
        {
            string outputRoot = ResolveExistingScreenerDataRoot(carrierRoot);
            string dataBlob = Path.Combine(outputRoot, "data.blob");
            string objectsRoot = Path.Combine(outputRoot, "objects");

            if (!File.Exists(dataBlob))
                throw new InvalidOperationException("Existing carrier update blocked: Screener data.blob is missing: " + dataBlob);

            if (!Directory.Exists(objectsRoot))
                throw new InvalidOperationException("Existing carrier update blocked: Screener objects folder is missing: " + objectsRoot);

            int objectCount = Directory.GetFiles(objectsRoot, "*.blob", SearchOption.TopDirectoryOnly).Length;
            if (objectCount == 0)
                throw new InvalidOperationException("Existing carrier update blocked: Screener object blobs are missing: " + objectsRoot);

            progress?.Invoke("[Update] Existing VSEC-Screener data.blob verified (" + objectCount.ToString(System.Globalization.CultureInfo.InvariantCulture) + " objects).");
        }

        private static void TryBuildDemoDataLensePayload(
            string carrierRoot,
            ProvisionProfile profile,
            string repoRoot,
            Action<string>? progress,
            byte[] storageContext)
        {
            if (!IsDemoOpenProfile(profile) || !ShouldWriteDemoApp(profile.BaselineApps, "VSEC-DataLens"))
                return;

            string outputRoot = GetDataLenseRoot(carrierRoot);
            string appRoot = Path.Combine(outputRoot, "app");
            string labRoot = Path.Combine(outputRoot, "runtime", "lab");
            string hardwareContextHex = Convert.ToHexString(storageContext);

            PrepareEmptyDataLenseOutput(carrierRoot, outputRoot, progress);
            Directory.CreateDirectory(appRoot);
            Directory.CreateDirectory(labRoot);

            progress?.Invoke("[Provision] Preparing VSEC-DataLense app/runtime on carrier.");
            CopyLatestDataLenseApp(appRoot, progress);
            RebindDataLenseVsecPacks(labRoot, repoRoot, hardwareContextHex, progress);
            RebindDataLenseIndexed8Packs(labRoot, repoRoot, hardwareContextHex, progress);
            CopyDataLenseDemoIndexes(outputRoot, progress);
            WriteDataLenseStartScript(carrierRoot);
            progress?.Invoke("[Provision] VSEC-DataLense VSEC-only payload ready and carrier-bound.");
        }

        private static string GetDataLenseRoot(string carrierRoot)
        {
            return Path.Combine(carrierRoot, DataLenseDataRootName);
        }

        private static void PrepareEmptyDataLenseOutput(string carrierRoot, string outputRoot, Action<string>? progress)
        {
            PrepareEmptyProductOutput(
                carrierRoot,
                outputRoot,
                DataLenseDataRootName,
                "[Update] Replacing existing VSEC-DataLense app/runtime payload.",
                progress);
        }

        private static void CopyLatestDataLenseApp(string appRoot, Action<string>? progress)
        {
            string sandboxProject = Path.Combine(
                @"C:\vsec5\VSEC_APPS",
                "VSEC-DATALENCE-SandboxHost",
                "Vsec.Apps.DataLense.SandboxHost.csproj");

            if (!File.Exists(sandboxProject))
                throw new InvalidOperationException("DataLense SandboxHost project not found: " + sandboxProject);

            progress?.Invoke("[Provision] Publishing latest VSEC-DataLense SandboxHost payload...");
            RunProcess(
                "dotnet",
                "publish "
                + Quote(sandboxProject)
                + " -c Debug -r win-x64 --self-contained -o "
                + Quote(appRoot)
                + " -v:minimal");

            string sourceExe = Path.Combine(appRoot, "Vsec.Apps.DataLense.SandboxHost.exe");
            if (!File.Exists(sourceExe))
                throw new InvalidOperationException("Published DataLense SandboxHost exe not found: " + sourceExe);

            RemoveDebugMetadata(appRoot);
        }

        private static void RebindDataLenseVsecPacks(
            string targetLabRoot,
            string repoRoot,
            string hardwareContextHex,
            Action<string>? progress)
        {
            string sourceLabRoot = ResolveDataLenseSourceLabRoot();
            string mediaToolDll = EnsureDataLenseMediaChunkPackTool(repoRoot, progress);
            string tempRoot = Path.Combine(ResolveLargeTempRoot(), "vsec-datalense-rebind-" + Guid.NewGuid().ToString("N"));
            int rebound = 0;

            try
            {
                Directory.CreateDirectory(tempRoot);

                foreach (string sourcePack in Directory.EnumerateDirectories(sourceLabRoot, "vsec_*", SearchOption.TopDirectoryOnly))
                {
                    string packName = Path.GetFileName(sourcePack);
                    if (packName.StartsWith("vsec_mutable_", StringComparison.OrdinalIgnoreCase))
                    {
                        progress?.Invoke("[Provision] Skipping mutable DataLense state pack " + packName + "; carrier starts with a fresh VSEC-mutable write layer.");
                        continue;
                    }

                    if (IsDataLenseLegacyInvoicePack(packName))
                    {
                        progress?.Invoke("[Provision] Skipping legacy DataLense invoice pack " + packName + "; Indexed8 VSEC-superindex replaces this layer.");
                        continue;
                    }

                    if (IsDataLenseIndexed8PackRoot(packName))
                    {
                        progress?.Invoke("[Provision] Skipping existing Indexed8 DataLense pack root " + packName + "; Indexed8 is rebound from the canonical source.");
                        continue;
                    }

                    string targetPack = Path.Combine(targetLabRoot, packName);
                    string restoredIndex = Path.Combine(tempRoot, packName + ".idx");
                    string restoreWorkDir = Path.Combine(tempRoot, packName + ".restore-work");
                    int chunkKb = GetDataLensePackChunkKb(packName);

                    progress?.Invoke("[Provision] Rebinding DataLense pack " + packName + " to this carrier...");
                    try
                    {
                        RunProcess(
                            "dotnet",
                            Quote(mediaToolDll)
                            + " restore-v12 "
                            + Quote(sourcePack)
                            + " "
                            + Quote(restoredIndex)
                            + " --hardware-context "
                            + DataLenseSourceHardwareContextHex
                            + " --overwrite"
                            + " --work-dir "
                            + Quote(restoreWorkDir));

                        RunProcessWithContextOnStdin(
                            "dotnet",
                            Quote(mediaToolDll)
                            + " pack-fast-v12 "
                            + Quote(restoredIndex)
                            + " "
                            + Quote(targetPack)
                            + " --hardware-context-stdin --seal-manifest"
                            + " --chunk-kb "
                            + chunkKb.ToString(System.Globalization.CultureInfo.InvariantCulture),
                            hardwareContextHex);

                        rebound++;
                    }
                    finally
                    {
                        TryDeleteFile(restoredIndex);
                        TryDeleteDirectory(restoreWorkDir);
                    }
                }
            }
            finally
            {
                try
                {
                    if (Directory.Exists(tempRoot))
                        Directory.Delete(tempRoot, recursive: true);
                }
                catch
                {
                    // Temporary plaintext indexes must not block provisioning completion.
                }
            }

            if (rebound == 0)
                throw new InvalidOperationException("No VSEC DataLense packs found in: " + sourceLabRoot);

            progress?.Invoke("[Provision] Rebound " + rebound.ToString(System.Globalization.CultureInfo.InvariantCulture) + " VSEC DataLense pack(s); plaintext lab files are not copied.");
        }

        private static bool IsDataLenseLegacyInvoicePack(string packName)
        {
            return packName.StartsWith("vsec_invoice_summary_shard_", StringComparison.OrdinalIgnoreCase)
                || packName.StartsWith("vsec_invoice_detail_shard_", StringComparison.OrdinalIgnoreCase)
                || (packName.StartsWith("vsec_invoice_detail_", StringComparison.OrdinalIgnoreCase)
                    && packName.EndsWith("_256kb", StringComparison.OrdinalIgnoreCase));
        }

        private static bool IsDataLenseIndexed8PackRoot(string packName)
        {
            return packName.StartsWith("vsec_invoice_indexed8_", StringComparison.OrdinalIgnoreCase)
                || string.Equals(packName, "vsec_full_telnova_facturen_indexed_8mb", StringComparison.OrdinalIgnoreCase);
        }

        private static void RebindDataLenseIndexed8Packs(
            string targetLabRoot,
            string repoRoot,
            string hardwareContextHex,
            Action<string>? progress)
        {
            string sourceRoot = ResolveDataLenseIndexed8SourceRoot();
            string sourceChunkRoot = Path.Combine(sourceRoot, "vsec_full_telnova_facturen_indexed_8mb", "chunks");
            if (!Directory.Exists(sourceChunkRoot))
                throw new InvalidOperationException("DataLense Indexed8 chunk source not found: " + sourceChunkRoot);

            string mediaToolDll = EnsureDataLenseMediaChunkPackTool(repoRoot, progress);
            string tempRoot = Path.Combine(ResolveLargeTempRoot(), "vsec-datalense-indexed8-rebind-" + Guid.NewGuid().ToString("N"));
            int rebound = 0;

            try
            {
                Directory.CreateDirectory(tempRoot);

                foreach (string sourcePack in Directory.EnumerateDirectories(sourceRoot, "vsec_invoice_indexed8_*", SearchOption.TopDirectoryOnly))
                {
                    string packName = Path.GetFileName(sourcePack);
                    string targetPack = Path.Combine(targetLabRoot, packName);
                    progress?.Invoke("[Provision] Rebinding Indexed8 DataLense pack " + packName + " to this carrier...");
                    RebindSingleDataLensePack(mediaToolDll, sourcePack, targetPack, hardwareContextHex, tempRoot, GetDataLenseIndexed8PackChunkKb(packName));
                    rebound++;
                }

                string targetChunkRoot = Path.Combine(targetLabRoot, "vsec_full_telnova_facturen_indexed_8mb", "chunks");
                foreach (string sourcePack in Directory.EnumerateDirectories(sourceChunkRoot, "chunk_*", SearchOption.TopDirectoryOnly))
                {
                    string packName = Path.GetFileName(sourcePack);
                    string targetPack = Path.Combine(targetChunkRoot, packName);
                    progress?.Invoke("[Provision] Rebinding Indexed8 DataLense invoice chunk " + packName + " to this carrier...");
                    RebindSingleDataLensePack(mediaToolDll, sourcePack, targetPack, hardwareContextHex, tempRoot, 8192);
                    rebound++;
                }
            }
            finally
            {
                TryDeleteDirectory(tempRoot);
            }

            if (rebound == 0)
                throw new InvalidOperationException("No DataLense Indexed8 VSEC packs found in: " + sourceRoot);

            progress?.Invoke("[Provision] Rebound " + rebound.ToString(System.Globalization.CultureInfo.InvariantCulture) + " Indexed8 VSEC DataLense pack(s); legacy invoice summary/detail shards are not copied.");
        }

        private static void RebindSingleDataLensePack(
            string mediaToolDll,
            string sourcePack,
            string targetPack,
            string hardwareContextHex,
            string tempRoot,
            int chunkKb)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(targetPack) ?? throw new InvalidOperationException("Invalid target pack path: " + targetPack));
            string packName = Path.GetFileName(sourcePack);
            string restoredIndex = Path.Combine(tempRoot, packName + "-" + Guid.NewGuid().ToString("N") + ".idx");
            string restoreWorkDir = Path.Combine(tempRoot, packName + "-" + Guid.NewGuid().ToString("N") + ".restore-work");

            try
            {
                RunProcess(
                    "dotnet",
                    Quote(mediaToolDll)
                    + " restore-v12 "
                    + Quote(sourcePack)
                    + " "
                    + Quote(restoredIndex)
                    + " --hardware-context "
                    + DataLenseSourceHardwareContextHex
                    + " --overwrite"
                    + " --work-dir "
                    + Quote(restoreWorkDir));

                RunProcessWithContextOnStdin(
                    "dotnet",
                    Quote(mediaToolDll)
                    + " pack-fast-v12 "
                    + Quote(restoredIndex)
                    + " "
                    + Quote(targetPack)
                    + " --hardware-context-stdin --seal-manifest"
                    + " --chunk-kb "
                    + chunkKb.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    hardwareContextHex);
            }
            finally
            {
                TryDeleteFile(restoredIndex);
                TryDeleteDirectory(restoreWorkDir);
            }
        }

        private static int GetDataLenseIndexed8PackChunkKb(string packName)
        {
            return packName.Contains("_16mb", StringComparison.OrdinalIgnoreCase) ? 16384 : 8192;
        }

        private static string ResolveLargeTempRoot()
        {
            string preferred = @"T:\vsec-temp";
            try
            {
                string? root = Path.GetPathRoot(preferred);
                if (!string.IsNullOrWhiteSpace(root) && Directory.Exists(root))
                {
                    Directory.CreateDirectory(preferred);
                    return preferred;
                }
            }
            catch
            {
                // Fall back to the process temp path when the large workspace drive is unavailable.
            }

            return Path.GetTempPath();
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch
            {
                // Temporary plaintext indexes must not block provisioning cleanup.
            }
        }

        private static void TryDeleteDirectory(string path)
        {
            try
            {
                if (Directory.Exists(path))
                    Directory.Delete(path, recursive: true);
            }
            catch
            {
                // Temporary restore work must not block provisioning cleanup.
            }
        }

        private static void CopyDataLenseDemoIndexes(string dataLenseRoot, Action<string>? progress)
        {
            string sourceIndexRoot = ResolveDataLenseSourceIndexRoot();
            if (string.IsNullOrWhiteSpace(sourceIndexRoot) || !Directory.Exists(sourceIndexRoot))
            {
                progress?.Invoke("[Provision] No DataLense demo index folder found; carrier will use only VSEC projections.");
                return;
            }

            string targetIndexRoot = Path.Combine(dataLenseRoot, "indexes");
            if (Directory.Exists(targetIndexRoot))
                Directory.Delete(targetIndexRoot, recursive: true);

            CopyDirectoryContentsFiltered(
                sourceIndexRoot,
                targetIndexRoot,
                file =>
                    !IsDataLensePlaintextCustomerIndexFile(file));
            long bytes = Directory.EnumerateFiles(targetIndexRoot, "*", SearchOption.AllDirectories).Sum(file => new FileInfo(file).Length);
            progress?.Invoke("[Provision] Copied DataLense demo carrier indexes to DataLens\\indexes (" + FormatBytes(bytes) + "). Full customer/invoice source remains VSEC-only.");
        }

        private static bool IsDataLensePlaintextCustomerIndexFile(string file)
        {
            string fileName = Path.GetFileName(file);
            if (string.Equals(fileName, "customer_directory.csv", StringComparison.OrdinalIgnoreCase)
                || string.Equals(fileName, "customer_directory_tokens.csv", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            string normalized = file.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
            string separator = Path.DirectorySeparatorChar.ToString();
            return normalized.Contains(separator + "customer_directory_token_shards" + separator, StringComparison.OrdinalIgnoreCase)
                || normalized.Contains(separator + "customer_card_projection_shards" + separator, StringComparison.OrdinalIgnoreCase);
        }

        private static void PackDataLenseFullDatabasePacks(
            string dataLenseRoot,
            string repoRoot,
            string hardwareContextHex,
            Action<string>? progress)
        {
            string customersSource = DataLenseFullCustomersSourcePath;
            string invoicesSource = DataLenseFullInvoicesSourcePath;

            if (!File.Exists(customersSource))
                throw new InvalidOperationException("DataLense full customers source not found: " + customersSource);
            if (!File.Exists(invoicesSource))
                throw new InvalidOperationException("DataLense full invoices source not found: " + invoicesSource);

            long sourceBytes = new FileInfo(customersSource).Length + new FileInfo(invoicesSource).Length;
            EnsureCarrierHasSpaceForDataLenseFullDatabase(dataLenseRoot, sourceBytes);

            string mediaToolDll = EnsureDataLenseMediaChunkPackTool(repoRoot, progress);
            string fullDbRoot = Path.Combine(dataLenseRoot, "full_db");
            Directory.CreateDirectory(fullDbRoot);

            progress?.Invoke("[Provision] Preparing full TelNova database as VSEC-only DataLense source packs.");
            progress?.Invoke("[Provision] Full DB source is not copied as plaintext; customers and invoices are packed into carrier-bound VSEC chunks.");

            PackDataLenseFullDatabaseFile(
                mediaToolDll,
                customersSource,
                Path.Combine(fullDbRoot, "vsec_full_telnova_customers_parquet_16mb"),
                hardwareContextHex,
                "customers",
                progress);

            PackDataLenseFullDatabaseFile(
                mediaToolDll,
                invoicesSource,
                Path.Combine(fullDbRoot, "vsec_full_telnova_facturen_parquet_16mb"),
                hardwareContextHex,
                "facturen",
                progress);

            WriteDataLenseFullDatabaseReadme(fullDbRoot);
            progress?.Invoke("[Provision] DataLense full database VSEC source packs ready on carrier.");
        }

        private static void PackDataLenseFullDatabaseFile(
            string mediaToolDll,
            string sourcePath,
            string targetPack,
            string hardwareContextHex,
            string label,
            Action<string>? progress)
        {
            progress?.Invoke("[Provision] Packing full TelNova " + label + " source to " + Path.GetFileName(targetPack) + "...");
            RunProcess(
                "dotnet",
                Quote(mediaToolDll)
                + " pack-fast-v12 "
                + Quote(sourcePath)
                + " "
                + Quote(targetPack)
                + " --hardware-context "
                + hardwareContextHex
                + " --chunk-mb "
                + DataLenseFullDatabaseChunkMb.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        private static void EnsureCarrierHasSpaceForDataLenseFullDatabase(string dataLenseRoot, long sourceBytes)
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(dataLenseRoot));
            if (string.IsNullOrWhiteSpace(root))
                return;

            var drive = new DriveInfo(root);
            long required = sourceBytes + 1024L * 1024L * 1024L;
            if (drive.AvailableFreeSpace < required)
            {
                throw new InvalidOperationException(
                    "Not enough free space for DataLense full database VSEC packs on carrier. Required about "
                    + FormatBytes(required)
                    + ", available "
                    + FormatBytes(drive.AvailableFreeSpace)
                    + ".");
            }
        }

        private static void WriteDataLenseFullDatabaseReadme(string fullDbRoot)
        {
            var builder = new StringBuilder();
            builder.AppendLine("# DataLense Full Database VSEC Packs");
            builder.AppendLine();
            builder.AppendLine("This folder contains the full TelNova v0.3 source database as carrier-bound VSEC packs.");
            builder.AppendLine("No plaintext Parquet source files are stored here.");
            builder.AppendLine();
            builder.AppendLine("Packs:");
            builder.AppendLine("- vsec_full_telnova_customers_parquet_16mb");
            builder.AppendLine("- vsec_full_telnova_facturen_parquet_16mb");
            builder.AppendLine();
            builder.AppendLine("The runtime demo uses fast semantic projections from DataLens\\runtime\\lab.");
            builder.AppendLine("This full_db layer is the semantically dead source layer for standalone carrier completeness and future on-carrier index building.");
            File.WriteAllText(Path.Combine(fullDbRoot, "README.md"), builder.ToString(), Encoding.UTF8);
        }

        private static string FormatBytes(long bytes)
        {
            double value = bytes;
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            int unit = 0;
            while (value >= 1024 && unit < units.Length - 1)
            {
                value /= 1024;
                unit++;
            }

            return value.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture) + " " + units[unit];
        }

        private static int GetDataLensePackChunkKb(string packName)
        {
            if (packName.Contains("_16mb", StringComparison.OrdinalIgnoreCase))
                return 16 * 1024;

            return 256;
        }

        private static string EnsureDataLenseMediaChunkPackTool(string repoRoot, Action<string>? progress)
        {
            string toolProject = Path.Combine(repoRoot, "tools_src", "Vsec.MediaChunkPack", "Vsec.MediaChunkPack.csproj");
            if (!File.Exists(toolProject))
                throw new InvalidOperationException("Vsec.MediaChunkPack project not found: " + toolProject);

            string toolDll = Path.Combine(repoRoot, "tools_src", "Vsec.MediaChunkPack", "bin", "Debug", "net8.0", "Vsec.MediaChunkPack.dll");
            if (!File.Exists(toolDll))
            {
                progress?.Invoke("[Provision] Building VSEC media chunk tooling...");
                RunProcess("dotnet", "build " + Quote(toolProject) + " -v:minimal");
            }

            if (!File.Exists(toolDll))
                throw new InvalidOperationException("Vsec.MediaChunkPack dll not found after build: " + toolDll);

            return toolDll;
        }

        private static string ResolveDataLenseSourceLabRoot()
        {
            string[] candidates =
            {
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_USB_PAYLOAD_WORK", "DataLens", "runtime", "lab"),
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_USB_PAYLOAD_WORK", "runtime", "lab"),
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_LAB_INDEX_v03")
            };

            foreach (string candidate in candidates)
            {
                if (!Directory.Exists(candidate))
                    continue;

                if (Directory.Exists(Path.Combine(candidate, "vsec_invoice_detail_chunk_locator_16mb")))
                    return candidate;
            }

            foreach (string candidate in candidates)
            {
                if (!Directory.Exists(candidate))
                    continue;

                if (Directory.EnumerateDirectories(candidate, "vsec_invoice_detail_shard_*", SearchOption.TopDirectoryOnly).Any())
                    return candidate;
            }

            foreach (string candidate in candidates)
            {
                if (!Directory.Exists(candidate))
                    continue;

                if (Directory.EnumerateDirectories(candidate, "vsec_*", SearchOption.TopDirectoryOnly).Any())
                    return candidate;
            }

            throw new InvalidOperationException("DataLense VSEC lab source not found. Expected DATALENSE_USB_PAYLOAD_WORK or DATALENSE_LAB_INDEX_v03.");
        }

        private static string ResolveDataLenseIndexed8SourceRoot()
        {
            string? configuredRoot = Environment.GetEnvironmentVariable("VSEC_DATALENSE_INDEXED8_SOURCE_ROOT");
            string[] candidates =
            {
                configuredRoot ?? string.Empty,
                DataLenseIndexed8SourceRoot,
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_INDEXED8_WORK"),
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_USB_PAYLOAD_WORK", "DataLens", "runtime", "lab"),
                Path.Combine(@"C:\vsec5", DataLenseIndexed8SourceRootName)
            };

            foreach (string candidate in candidates)
            {
                if (IsValidIndexed8SourceRoot(candidate))
                    return candidate;
            }

            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (!drive.IsReady)
                    continue;

                string candidate = Path.Combine(drive.RootDirectory.FullName, DataLenseIndexed8SourceRootName);
                if (IsValidIndexed8SourceRoot(candidate))
                    return candidate;
            }

            throw new InvalidOperationException(
                "DataLense Indexed8 source not found. Expected "
                + DataLenseIndexed8SourceRoot
                + " or <drive>:\\"
                + DataLenseIndexed8SourceRootName
                + " with locator packs and 8MB invoice chunks.");
        }

        private static bool IsValidIndexed8SourceRoot(string? candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate) || !Directory.Exists(candidate))
                return false;

            return Directory.Exists(Path.Combine(candidate, "vsec_invoice_indexed8_customer_locator_catalog_16mb"))
                && Directory.Exists(Path.Combine(candidate, "vsec_invoice_indexed8_chunk_locator_16mb"))
                && Directory.Exists(Path.Combine(candidate, "vsec_full_telnova_facturen_indexed_8mb", "chunks"));
        }

        private static string ResolveDataLenseSourceIndexRoot()
        {
            string[] candidates =
            {
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_USB_PAYLOAD_WORK", "DataLens", "indexes"),
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_USB_PAYLOAD_WORK", "indexes"),
                Path.Combine(@"C:\vsec5\TESTMAP", "DATALENSE_LAB_INDEX_v03", "indexes")
            };

            foreach (string candidate in candidates)
            {
                if (!Directory.Exists(candidate))
                    continue;

                if (Directory.EnumerateFiles(candidate, "*", SearchOption.AllDirectories).Any())
                    return candidate;
            }

            return string.Empty;
        }

        // Product-key patch: the script holds no context. Start.exe asks a registered key and hands the context to
        // DataLense through the standard input of the process it starts.
        private static void WriteDataLenseStartScript(string carrierRoot)
        {
            string startRoot = Path.Combine(carrierRoot, "start");
            Directory.CreateDirectory(startRoot);

            string scriptPath = Path.Combine(startRoot, "DataLense-VSEC-only.cmd");
            var builder = new StringBuilder();
            builder.AppendLine("@echo off");
            builder.AppendLine("setlocal");
            builder.AppendLine();
            builder.AppendLine("set \"USB_ROOT=%~dp0..\"");
            builder.AppendLine("start \"VSEC DataLense VSEC-only\" \"%USB_ROOT%\\Start.exe\" --app datalense");
            File.WriteAllText(scriptPath, builder.ToString(), Encoding.ASCII);
        }

        private static void TryBuildDemoScreenerDataBlob(
            string carrierRoot,
            ProvisionProfile profile,
            string repoRoot,
            Action<string>? progress,
            bool rebuildFourKMedia)
        {
            if (!IsDemoOpenProfile(profile) || !ShouldWriteDemoApp(profile.BaselineApps, "VSEC-Screener"))
                return;

            string payloadDir = Path.Combine(@"C:\vsec5\TESTMAP", "Screener_usb_payload_WORK");
            if (!Directory.Exists(payloadDir))
                throw new InvalidOperationException("Screener payload directory not found: " + payloadDir);

            EnsureScreenerPayloadFresh(payloadDir, progress);

            string toolDll = PackageScreenerToolingOnCarrier(carrierRoot, repoRoot, progress);

            string outputRoot = GetScreenerDataRoot(carrierRoot);
            string hardwareContextHex = Convert.ToHexString(ComputeHardwareContextForDisk(carrierRoot));

            progress?.Invoke("[Provision] Preparing VSEC-Screener for this USB from the prepared demo source package...");
            progress?.Invoke("[Provision] data.blob stores the Screener runtime, subtitles and 1080p baseline. The 4K movie is bound per USB as a separate VSEC media dataset.");
            PrepareEmptyScreenerDataBlobOutput(carrierRoot, outputRoot, progress);
            RunProcess(
                "dotnet",
                Quote(toolDll)
                + " build-screener-v01 "
                + Quote(payloadDir)
                + " "
                + Quote(outputRoot)
                + " --hardware-context "
                + hardwareContextHex);
            progress?.Invoke("[Provision] VSEC-Screener data.blob ready on carrier.");

            if (rebuildFourKMedia)
            {
                BuildScreenerFourKMediaMap(carrierRoot, payloadDir, repoRoot, hardwareContextHex, progress);
            }
            else
            {
                VerifyScreenerFourKMediaMapPresent(carrierRoot, progress);
            }

            CopyScreenerQuickTestToCarrier(carrierRoot, progress);
        }

        private static void CopyScreenerQuickTestToCarrier(string carrierRoot, Action<string>? progress)
        {
            string sourceRoot = Path.Combine(@"C:\vsec5\TESTMAP");
            string[] files =
            [
                "ScreenerUsbQuickTest.cmd",
                "ScreenerUsbQuickTest.ps1",
                "ScreenerClearCache.cmd",
                "ScreenerClearCache.ps1"
            ];

            foreach (string file in files)
            {
                string source = Path.Combine(sourceRoot, file);
                if (!File.Exists(source))
                    continue;

                File.Copy(source, Path.Combine(carrierRoot, file), overwrite: true);
            }

            progress?.Invoke("[Provision] Packaged Screener USB quick test on carrier.");
        }

        private static string PackageScreenerToolingOnCarrier(string carrierRoot, string repoRoot, Action<string>? progress)
        {
            string toolProject = Path.Combine(repoRoot, "tools_src", "Vsec.DataBlobPack", "Vsec.DataBlobPack.csproj");
            if (!File.Exists(toolProject))
                throw new InvalidOperationException("Vsec.DataBlobPack project not found: " + toolProject);

            string toolDll = Path.Combine(repoRoot, "tools_src", "Vsec.DataBlobPack", "bin", "Debug", "net8.0", "Vsec.DataBlobPack.dll");
            progress?.Invoke("[Provision] Building VSEC data.blob tooling...");
            RunProcess("dotnet", "build " + Quote(toolProject) + " -v:minimal");

            if (!File.Exists(toolDll))
                throw new InvalidOperationException("Vsec.DataBlobPack DLL not found after build: " + toolDll);

            PublishSelfContainedToolOnCarrier(
                toolProject,
                Path.Combine(carrierRoot, "tools", "Vsec.DataBlobPack"),
                "VSEC data.blob tool",
                progress);
            PackagePhase5ContainerBuilderOnCarrier(carrierRoot, repoRoot, progress);
            progress?.Invoke("[Provision] Packaged VSEC data.blob activation tooling on carrier.");

            return toolDll;
        }

        private static void PackagePhase5ContainerBuilderOnCarrier(string carrierRoot, string repoRoot, Action<string>? progress)
        {
            string builderProject = FindContainerBuilderProject(repoRoot);
            string builderDll = EnsureContainerBuilderBuilt(builderProject);
            string builderDir = Path.GetDirectoryName(builderDll)
                ?? throw new InvalidOperationException("Cannot resolve Phase5.ContainerBuilder output directory.");
            string targetDir = Path.Combine(carrierRoot, "tools_src", "Phase5.ContainerBuilder", "bin", "Debug", "net8.0");

            CopyDirectoryContents(builderDir, targetDir);
            PublishSelfContainedToolOnCarrier(
                builderProject,
                Path.Combine(carrierRoot, "tools", "Phase5.ContainerBuilder"),
                "VSEC container tool",
                progress);
            progress?.Invoke("[Provision] Packaged VSEC container tooling on carrier.");
        }

        private static void PublishSelfContainedToolOnCarrier(
            string projectPath,
            string targetDir,
            string label,
            Action<string>? progress)
        {
            if (!File.Exists(projectPath))
                throw new InvalidOperationException(label + " project not found: " + projectPath);

            Directory.CreateDirectory(targetDir);
            progress?.Invoke("[Provision] Publishing " + label + " for portable carrier use...");
            RunProcess(
                "dotnet",
                "publish "
                + Quote(projectPath)
                + " -c Debug -r win-x64 --self-contained -o "
                + Quote(targetDir)
                + " -v:minimal");
        }

        private static void PrepareEmptyScreenerDataBlobOutput(string carrierRoot, string outputRoot, Action<string>? progress)
        {
            string carrierFullPath = Path.GetFullPath(carrierRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            string outputFullPath = Path.GetFullPath(outputRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (!outputFullPath.StartsWith(carrierFullPath, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to clear Screener data.blob outside carrier root: " + outputRoot);

            if (!string.Equals(Path.GetFileName(outputFullPath), ScreenerDataRootName, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(Path.GetFileName(outputFullPath), LegacyScreenerDataRootName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to clear unexpected Screener data.blob directory: " + outputRoot);

            if (!Directory.Exists(outputRoot))
                return;

            progress?.Invoke("[Update] Replacing existing Screener data.blob catalog/runtime package.");
            Directory.Delete(outputRoot, recursive: true);
        }

        private static void EnsureScreenerPayloadFresh(string payloadDir, Action<string>? progress)
        {
            string sandboxProject = Path.Combine(
                @"C:\vsec5\VSEC_APPS",
                "VSEC-Screener-SandboxHost",
                "Vsec.Apps.Screener.SandboxHost.csproj");

            if (!File.Exists(sandboxProject))
                throw new InvalidOperationException("Screener SandboxHost project not found: " + sandboxProject);

            progress?.Invoke("[Provision] Publishing latest VSEC-Screener SandboxHost payload...");
            RunProcess("dotnet", "publish " + Quote(sandboxProject) + " -c Debug -r win-x64 --self-contained -v:minimal");

            string buildOutputDir = Path.Combine(
                @"C:\vsec5\VSEC_APPS",
                "VSEC-Screener-SandboxHost",
                "bin",
                "Debug",
                "net8.0-windows",
                "win-x64",
                "publish");

            string sourceExe = Path.Combine(buildOutputDir, "Vsec.Apps.Screener.SandboxHost.exe");
            if (!File.Exists(sourceExe))
                throw new InvalidOperationException("Built Screener SandboxHost exe not found: " + sourceExe);

            File.Copy(sourceExe, Path.Combine(payloadDir, "Vsec.Apps.Screener.SandboxHost.exe"), overwrite: true);

            string sourcePdb = Path.Combine(buildOutputDir, "Vsec.Apps.Screener.SandboxHost.pdb");
            if (File.Exists(sourcePdb))
                File.Copy(sourcePdb, Path.Combine(payloadDir, "Vsec.Apps.Screener.SandboxHost.pdb"), overwrite: true);

            progress?.Invoke("[Provision] Latest VSEC-Screener SandboxHost payload copied into demo source package.");
        }

        private static void PrepareEmptyScreenerMediaPackOutput(string carrierRoot, string outputPack, Action<string>? progress)
        {
            string carrierFullPath = Path.GetFullPath(carrierRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            string outputFullPath = Path.GetFullPath(outputPack).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (!outputFullPath.StartsWith(carrierFullPath, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to clear Screener media outside carrier root: " + outputPack);

            if (!string.Equals(Path.GetFileName(outputFullPath), "4k", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(Path.GetFileName(outputFullPath), LegacyScreenerMediaPackName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to clear unexpected Screener media directory: " + outputPack);

            if (!Directory.Exists(outputPack))
                return;

            progress?.Invoke("[Media] Replacing existing 4K media chunk dataset.");
            Directory.Delete(outputPack, recursive: true);
        }

        private static void VerifyScreenerFourKMediaMapPresent(string carrierRoot, Action<string>? progress)
        {
            string outputPack = ResolveExistingScreenerMediaPack(carrierRoot);
            string manifestPath = Path.Combine(outputPack, "vsecmedia-manifest.json");
            string chunksRoot = Path.Combine(outputPack, "chunks");

            if (!File.Exists(manifestPath))
                throw new InvalidOperationException("Existing carrier update blocked: 4K media manifest is missing: " + manifestPath);

            if (!Directory.Exists(chunksRoot))
                throw new InvalidOperationException("Existing carrier update blocked: 4K media chunks folder is missing: " + chunksRoot);

            using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(manifestPath));
            JsonElement root = manifest.RootElement;

            int expectedChunkCount = root.TryGetProperty("chunk_count", out JsonElement chunkCountElement)
                ? chunkCountElement.GetInt32()
                : 0;

            if (expectedChunkCount <= 0)
                throw new InvalidOperationException("Existing carrier update blocked: 4K media manifest has no chunk_count.");

            if (root.TryGetProperty("hardware_context_sha256", out JsonElement hardwareHashElement))
            {
                string manifestHardwareHash = hardwareHashElement.GetString() ?? string.Empty;
                byte[] hardwareContext = ComputeHardwareContextForDisk(carrierRoot);
                string hardwareContextHex = Convert.ToHexString(hardwareContext);
                string currentHardwareHash = Convert.ToHexString(
                    System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(hardwareContextHex.Trim()))).ToLowerInvariant();

                if (!string.Equals(manifestHardwareHash, currentHardwareHash, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Existing carrier update blocked: 4K media chunks are bound to another carrier.");
            }

            int presentChunkCount = 0;
            if (root.TryGetProperty("chunks", out JsonElement chunksElement) && chunksElement.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement chunk in chunksElement.EnumerateArray())
                {
                    string relativePath = chunk.TryGetProperty("relative_path", out JsonElement pathElement)
                        ? pathElement.GetString() ?? string.Empty
                        : string.Empty;

                    if (string.IsNullOrWhiteSpace(relativePath))
                        throw new InvalidOperationException("Existing carrier update blocked: 4K media manifest contains a chunk without relative_path.");

                    string chunkPath = Path.Combine(outputPack, relativePath.Replace('/', Path.DirectorySeparatorChar));
                    if (!File.Exists(chunkPath))
                        throw new InvalidOperationException("Existing carrier update blocked: missing 4K media chunk: " + chunkPath);

                    presentChunkCount++;
                }
            }

            if (presentChunkCount != expectedChunkCount)
                throw new InvalidOperationException("Existing carrier update blocked: 4K media chunk count mismatch.");

            int blobCount = Directory.GetFiles(chunksRoot, "*.blob", SearchOption.TopDirectoryOnly).Length;
            if (blobCount < expectedChunkCount)
                throw new InvalidOperationException("Existing carrier update blocked: no 4K media chunks were found in: " + chunksRoot);

            progress?.Invoke("[Update] Existing 4K media dataset verified and preserved (" + expectedChunkCount.ToString(System.Globalization.CultureInfo.InvariantCulture) + " chunks).");
        }

        private static void BuildScreenerFourKMediaMap(
            string carrierRoot,
            string payloadDir,
            string repoRoot,
            string hardwareContextHex,
            Action<string>? progress)
        {
            string sourceMovie = ResolveScreenerFourKSourceForProvision(payloadDir);
            if (!File.Exists(sourceMovie))
                throw new InvalidOperationException("Screener 4K source movie not found: " + sourceMovie);

            string mediaToolProject = Path.Combine(repoRoot, "tools_src", "Vsec.MediaChunkPack", "Vsec.MediaChunkPack.csproj");
            if (!File.Exists(mediaToolProject))
                throw new InvalidOperationException("Vsec.MediaChunkPack project not found: " + mediaToolProject);

            string mediaToolDll = Path.Combine(repoRoot, "tools_src", "Vsec.MediaChunkPack", "bin", "Debug", "net8.0", "Vsec.MediaChunkPack.dll");
            if (!File.Exists(mediaToolDll))
            {
                progress?.Invoke("[Provision] Building VSEC media chunk tooling...");
                RunProcess("dotnet", "build " + Quote(mediaToolProject) + " -v:minimal");
            }

            if (!File.Exists(mediaToolDll))
                throw new InvalidOperationException("Vsec.MediaChunkPack DLL not found after build: " + mediaToolDll);

            string outputPack = GetScreenerMediaPackRoot(carrierRoot);
            PrepareEmptyScreenerMediaPackOutput(carrierRoot, outputPack, progress);
            progress?.Invoke("[Provision] Preparing 4K Screener dataset for this USB...");
            progress?.Invoke("[Provision] Mother reuses the prepared source movie, splits it into 80 MB VSEC chunks, and binds each chunk to this carrier. For batch runs, every USB receives its own bound chunk set.");
            RunProcess(
                "dotnet",
                Quote(mediaToolDll)
                + " pack-fast-v12 "
                + Quote(sourceMovie)
                + " "
                + Quote(outputPack)
                + " --hardware-context "
                + hardwareContextHex
                + " --chunk-mb 80");
            progress?.Invoke("[Provision] Hardware-bound 4K media dataset ready on carrier.");
        }

        private static string GetScreenerDataRoot(string carrierRoot)
        {
            return Path.Combine(carrierRoot, ScreenerDataRootName);
        }

        private static string ResolveExistingScreenerDataRoot(string carrierRoot)
        {
            string productRoot = GetScreenerDataRoot(carrierRoot);
            if (File.Exists(Path.Combine(productRoot, "data.blob")))
                return productRoot;

            string legacyRoot = Path.Combine(carrierRoot, LegacyScreenerDataRootName);
            if (File.Exists(Path.Combine(legacyRoot, "data.blob")))
                return legacyRoot;

            return productRoot;
        }

        private static string GetScreenerMediaPackRoot(string carrierRoot)
        {
            return Path.Combine(
                carrierRoot,
                ScreenerMediaPackRelativeParts[0],
                ScreenerMediaPackRelativeParts[1],
                ScreenerMediaPackRelativeParts[2]);
        }

        private static string ResolveExistingScreenerMediaPack(string carrierRoot)
        {
            string productRoot = GetScreenerMediaPackRoot(carrierRoot);
            if (File.Exists(Path.Combine(productRoot, "vsecmedia-manifest.json")))
                return productRoot;

            string legacyRoot = Path.Combine(carrierRoot, LegacyScreenerMediaPackName);
            if (File.Exists(Path.Combine(legacyRoot, "vsecmedia-manifest.json")))
                return legacyRoot;

            return productRoot;
        }

        private static string ResolveScreenerFourKSourceForProvision(string payloadDir)
        {
            string[] candidates =
            {
                Path.Combine(payloadDir, "media", "Sintel.2010.4k.mkv"),
                Path.Combine(@"C:\vsec5\TESTMAP\Screener_materiaal", "Sintel.2010.4k.mkv")
            };

            foreach (string candidate in candidates)
            {
                if (File.Exists(candidate))
                    return candidate;
            }

            return candidates[0];
        }

        private void TryBuildRuntimeBlob(int diskNumber, string uxRoot, string dataRoot, ProvisionProfile profile, string repoRoot, byte[] runtimeKey)
        {
            string masterUiPublishDir = Path.Combine(
                repoRoot, "src", "Master.UI.Wpf",
                "bin", "Release", "net8.0-windows", "win-x64", "publish");

            if (!Directory.Exists(masterUiPublishDir)) return;

            string startExe = Path.Combine(masterUiPublishDir, "Start.exe");
            if (!File.Exists(startExe)) return;

            string runtimeDir = Path.Combine(dataRoot, "runtime");
            Directory.CreateDirectory(runtimeDir);
            string runtimeBlobPath = Path.Combine(runtimeDir, "runtime.blob");

            string usbId = diskNumber >= 0
                ? ResolveUsbIdForDisk(diskNumber)
                : (Path.GetPathRoot(uxRoot)?.TrimEnd('\\') ?? "existing-carrier");
            string buildLabel = profile.ProfileName ?? "unknown";

            // Inline RuntimeBlobBuilder logica — vermijdt circulaire dependency
            // Mother.Core → Mother.Orchestrator → Mother.Core.
            BuildRuntimeBlob(runtimeKey, masterUiPublishDir, runtimeBlobPath, usbId, buildLabel);
        }

        public static string ComputeHardwareContextHexForCarrier(string carrierRoot)
        {
            if (string.IsNullOrWhiteSpace(carrierRoot))
                throw new ArgumentException("Carrier root is required.", nameof(carrierRoot));

            return Convert.ToHexString(ComputeHardwareContextForDisk(carrierRoot));
        }

        private static string NormalizeCarrierRoot(string carrierRoot)
        {
            string root = (carrierRoot ?? string.Empty).Trim();
            if (root.Length == 2 && root[1] == ':')
                return root + "\\";

            if (root.Length > 0)
                return root.TrimEnd('\\') + "\\";

            return root;
        }

        private static void BuildRuntimeBlob(
            byte[] runtimeKey32,
            string publishDir,
            string outputBlobPath,
            string runtimeVersion,
            string motherBuild)
        {
            RuntimeBaselineManifest.Ensure(
                publishDir,
                freezeId: runtimeVersion,
                canonVersion: "CANON-007_ADD_v1.1");

            // ZIP de publish-directory
            var perFileSha256 = new System.Collections.Generic.Dictionary<string, string>();
            byte[] zipBytes = BuildZip(publishDir, perFileSha256);

            // payload_zip_sha256
            byte[] zipHashBytes = System.Security.Cryptography.SHA256.HashData(zipBytes);
            string payloadZipSha256 = Convert.ToHexString(zipHashBytes).ToLowerInvariant();

            // Manifest
            var manifest = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new
            {
                manifest_version             = 1,
                runtime_version              = runtimeVersion,
                payload_zip_sha256           = payloadZipSha256,
                payload_zip_length           = (long)zipBytes.Length,
                per_file_sha256              = perFileSha256,
                created_by_mother_build      = motherBuild,
                minimum_bootstrapper_version = "1.0.0",
                created_at_utc               = DateTime.UtcNow.ToString("O"),
            });

            // Plaintext: uint32_LE manifest_len || manifest_bytes || zip_bytes
            byte[] plaintext = new byte[4 + manifest.Length + zipBytes.Length];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(
                plaintext.AsSpan(0, 4), (uint)manifest.Length);
            Buffer.BlockCopy(manifest, 0, plaintext, 4, manifest.Length);
            Buffer.BlockCopy(zipBytes, 0, plaintext, 4 + manifest.Length, zipBytes.Length);

            // Nonce + AES-256-GCM
            byte[] nonce      = new byte[12];
            System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);
            if (runtimeKey32.Length != 32)
                throw new InvalidOperationException("The runtime key is 32 bytes.");
            byte[] runtimeKey = (byte[])runtimeKey32.Clone();   // K_rt (product-key patch), no longer HKDF(fingerprint)

            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag        = new byte[16];

            try
            {
                using var aes = new System.Security.Cryptography.AesGcm(runtimeKey, 16);
                aes.Encrypt(nonce, plaintext, ciphertext, tag);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(runtimeKey);
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(plaintext);
            }

            // Header (32 bytes) + ciphertext + tag
            using var output = new FileStream(outputBlobPath, FileMode.Create, FileAccess.Write);
            output.Write(System.Text.Encoding.ASCII.GetBytes("VSECRUNT")); // 8 bytes
            Span<byte> verBuf = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(verBuf, 1);
            output.Write(verBuf);                    // 4 bytes version
            output.Write(new byte[4]);               // 4 bytes reserved
            output.Write(nonce);                     // 12 bytes nonce (offset 16)
            output.Write(new byte[4]);               // 4 bytes reserved
            output.Write(ciphertext);
            output.Write(tag);
        }

        private static byte[] BuildZip(
            string publishDir,
            System.Collections.Generic.Dictionary<string, string> perFileSha256)
        {
            using var ms = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(
                ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                string[] files = Directory.GetFiles(publishDir, "*", SearchOption.AllDirectories);
                Array.Sort(files);

                foreach (string file in files)
                {
                    string rel = Path.GetRelativePath(publishDir, file).Replace(Path.DirectorySeparatorChar, '/');
                    byte[] fileBytes = File.ReadAllBytes(file);
                    byte[] fileHash  = System.Security.Cryptography.SHA256.HashData(fileBytes);
                    perFileSha256[rel] = Convert.ToHexString(fileHash).ToLowerInvariant();

                    var entry = zip.CreateEntry(rel, System.IO.Compression.CompressionLevel.Optimal);
                    using var es = entry.Open();
                    es.Write(fileBytes);
                }
            }
            return ms.ToArray();
        }

        // CANONIEKE ROUTE — conform CANON-002 §C.2.1.
        // Identiek aan Vsec.Runtime.Core (gebruikt door vsec.blob) en aan
        // Vsec.Bootstrapper (gebruikt door runtime.blob-decrypt).
        // Een bron van waarheid: het single-volume VSEC-root is leidend.
        private static byte[] ComputeHardwareContextForDisk(string uxRoot)
        {
            var source = new UsbContextSourceWmi(uxRoot);
            return UsbContext.BuildHardwareContext(source).Serialize28Bytes();
        }

        private static string BuildProvisionJson(ProvisionProfile profile)
        {
            bool isMasterRole =
                string.Equals(profile.Role, "consumer_master", StringComparison.Ordinal) ||
                string.Equals(profile.Role, "business_master", StringComparison.Ordinal) ||
                string.Equals(profile.Role, "demo_master", StringComparison.Ordinal);

            object meta;

            if (isMasterRole)
            {
                bool demoOpen = IsDemoOpenProfile(profile);
                meta = new
                {
                    profile = profile.ProfileName,
                    role = profile.Role,
                    allow_worlds = profile.AllowWorlds,
                    allow_pairing = profile.AllowPairing,
                    allow_admin_unlock = profile.AllowAdminUnlock,
                    demo_open_mode = demoOpen,
                    implicit_world = demoOpen && profile.ImplicitWorld,
                    immutable = demoOpen && profile.Immutable,
                    baseline_apps = profile.BaselineApps,
                    created_utc = DateTime.UtcNow,
                    slot_count = demoOpen ? 1 : 10  // Demo-Open has one implicit immutable world.
                };
            }
            else
            {
                // TrustKey-rollen: géén slot_count field (ProvisionParser fail-closed bij aanwezigheid)
                meta = new
                {
                    profile = profile.ProfileName,
                    role = profile.Role,
                    allow_worlds = profile.AllowWorlds,
                    allow_pairing = profile.AllowPairing,
                    allow_admin_unlock = profile.AllowAdminUnlock,
                    baseline_apps = profile.BaselineApps,
                    created_utc = DateTime.UtcNow
                };
            }

            return JsonSerializer.Serialize(
                meta,
                new JsonSerializerOptions { WriteIndented = true });
        }

        private void CopyLauncherExe(string uxRoot, string launcherBaseName, string repoRoot)
        {
            // H.1B: Master.UI.Wpf (Start.exe) zit in een ander pad dan de klassieke Launchers.
            if (string.Equals(launcherBaseName, "Start", StringComparison.OrdinalIgnoreCase))
            {
                // H.1E: Vsec.Bootstrapper is de eindklant-exe op VSEC.
                // Bootstrapper is klein (~12 MB), self-contained, geen WPF natives.
                // Master.UI.Wpf payload zit als runtime.blob naast Start.exe.
                //
                // Volgorde: eerst Bootstrapper proberen (H.1D), dan Master.UI.Wpf (H.1B-SC fallback).
                string bootstrapperPublish = Path.Combine(
                    repoRoot, "src", "Vsec.Bootstrapper",
                    "bin", "Release", "net8.0-windows", "win-x64", "publish", "Start.exe");

                string masterUiPublish = Path.Combine(
                    repoRoot, "src", "Master.UI.Wpf",
                    "bin", "Release", "net8.0-windows", "win-x64", "publish", "Start.exe");

                if (File.Exists(bootstrapperPublish))
                {
                    // H.1D: alleen Start.exe van bootstrapper (geen directory-copy — bootstrapper heeft geen sidecars)
                    string target = Path.Combine(uxRoot, "Start.exe");
                    File.Copy(bootstrapperPublish, target, true);
                }
                else if (File.Exists(masterUiPublish))
                {
                    // H.1B-SC fallback: directory-copy van Master.UI.Wpf publish-folder
                    string publishDir = Path.GetDirectoryName(masterUiPublish)!;
                    CopyDirectoryContents(publishDir, uxRoot);
                }
                else
                {
                    throw new InvalidOperationException(
                        "Start.exe niet gevonden in publish-directory. Draai eerst:\n" +
                        "  dotnet publish src\\Vsec.Bootstrapper\\Vsec.Bootstrapper.csproj -c Release -r win-x64 --self-contained\n" +
                        "Verwacht: " + bootstrapperPublish);
                }
            }
            else
            {
                string launcherPublishDir = Path.Combine(
                    repoRoot, "src", "Launchers", launcherBaseName,
                    "bin", "Release", "net8.0-windows7.0", "win-x64", "publish");

                string source = Path.Combine(launcherPublishDir, launcherBaseName + ".exe");

                if (!File.Exists(source))
                {
                    string fallback = Path.Combine(
                        repoRoot, "src", "Launchers", launcherBaseName,
                        "bin", "Release", "net8.0-windows7.0", "win-x64",
                        launcherBaseName + ".exe");

                    if (File.Exists(fallback))
                        source = fallback;
                    else
                        throw new InvalidOperationException("Launcher EXE not found: " + source);
                }

                string target = Path.Combine(uxRoot, launcherBaseName + ".exe");
                File.Copy(source, target, true);
            }
        }

        private static void CopyDirectoryContents(string sourceDir, string targetDir)
        {
            // Kopieer alle files uit sourceDir naar targetDir (niet-recursief voor de root,
            // maar recursief voor eventuele subdirectories — .NET runtime heeft geen subdirs
            // bij framework-dependent publish, maar self-contained wel).
            Directory.CreateDirectory(targetDir);

            foreach (string file in Directory.GetFiles(sourceDir))
            {
                string fileName = Path.GetFileName(file);
                File.Copy(file, Path.Combine(targetDir, fileName), true);
            }

            foreach (string subDir in Directory.GetDirectories(sourceDir))
            {
                string dirName = Path.GetFileName(subDir);
                CopyDirectoryContents(subDir, Path.Combine(targetDir, dirName));
            }
        }

        private static void CopyDirectoryContentsFiltered(string sourceDir, string targetDir, Func<string, bool> shouldCopyFile)
        {
            Directory.CreateDirectory(targetDir);

            foreach (string file in Directory.GetFiles(sourceDir))
            {
                if (!shouldCopyFile(file))
                    continue;

                string fileName = Path.GetFileName(file);
                File.Copy(file, Path.Combine(targetDir, fileName), true);
            }

            foreach (string subDir in Directory.GetDirectories(sourceDir))
            {
                string dirName = Path.GetFileName(subDir);
                CopyDirectoryContentsFiltered(subDir, Path.Combine(targetDir, dirName), shouldCopyFile);
            }
        }

        private static string GetLauncherBaseName(string role)
        {
            switch ((role ?? string.Empty).Trim().ToLowerInvariant())
            {
                case "consumer_master":
                    // H.1B: Master.UI.Wpf (Start.exe) vervangt StartC als consumer-runtime.
                    // Start.exe publish-output: src\Master.UI.Wpf\bin\Release\net8.0-windows\win-x64\publish\Start.exe
                    return "Start";

                case "business_master":
                    return "StartB";

                case "demo_master":
                    // Demo-Open must boot through the runtime bootstrapper.
                    // The app selector lives in Master.UI.Wpf inside runtime.blob;
                    // legacy StartD cannot host the AppBase/Demo-Open path.
                    return "Start";

                case "trustkey":
                case "consumer_loper":
                    return "StartT";

                default:
                    throw new InvalidOperationException("Unsupported launcher role: " + role);
            }
        }

        private static string GetBlobFileName(string role)
        {
            return "vsec.blob";
        }

        private static bool IsMasterRole(string role)
        {
            return string.Equals(role, "consumer_master", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(role, "business_master", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(role, "demo_master", StringComparison.OrdinalIgnoreCase);
        }

        private static void EnsureMasterReleaseArtifacts(string repoRoot, Action<string>? progress)
        {
            string bootstrapperProject = Path.Combine(
                repoRoot, "src", "Vsec.Bootstrapper", "Vsec.Bootstrapper.csproj");

            string masterUiProject = Path.Combine(
                repoRoot, "src", "Master.UI.Wpf", "Master.UI.Wpf.csproj");

            PublishReleaseWinX64(bootstrapperProject, "Bootstrapper", progress);
            PublishReleaseWinX64(masterUiProject, "Master runtime", progress);
        }

        private static void PublishReleaseWinX64(string projectPath, string label, Action<string>? progress)
        {
            if (!File.Exists(projectPath))
                throw new InvalidOperationException(label + " project not found: " + projectPath);

            progress?.Invoke("[Provision] Publishing latest " + label + "...");

            RunProcess(
                "dotnet",
                "publish " + Quote(projectPath) + " -c Release -r win-x64 --self-contained");

            progress?.Invoke("[Provision] Published latest " + label + ".");
        }

        private static void WriteAutorun(string root)
        {
            string text =
                "[AutoRun]" + Environment.NewLine +
                "open=Start.exe" + Environment.NewLine +
                "action=Start V-Sec" + Environment.NewLine +
                "label=VSEC" + Environment.NewLine;
            File.WriteAllText(Path.Combine(root, "autorun.inf"), text, Encoding.ASCII);
        }

        private void BuildRealBlob(
            int diskNumber,
            string uxRoot,
            string provisionJson,
            string roleText,
            string blobPath,
            ProvisionRequest request)
        {
            string hardwareContextHex = Convert.ToHexString(ComputeHardwareContextForDisk(uxRoot));

            string repoRoot = FindRepoRoot();
            string projectPath = FindContainerBuilderProject(repoRoot);
            string dllPath = EnsureContainerBuilderBuilt(projectPath);

            string stagingRoot = Path.Combine(
                Path.GetTempPath(),
                "VSEC",
                "ProvisionStage",
                Guid.NewGuid().ToString("N"));

            Directory.CreateDirectory(stagingRoot);

            try
            {
                File.WriteAllText(Path.Combine(stagingRoot, "provision.json"), provisionJson, Encoding.ASCII);
                File.WriteAllText(Path.Combine(stagingRoot, "role.txt"), NormalizeRole(roleText), Encoding.ASCII);

                if (IsTrustKeyRole(roleText))
                    WriteTrustKeyPayload(stagingRoot, request);
                else if (IsDemoOpenProfile(request.Profile))
                    WriteDemoOpenPayload(stagingRoot, request.Profile?.BaselineApps);
                else
                    WriteMasterPayload(stagingRoot);

                RunProcess(
                    "dotnet",
                    Quote(dllPath)
                    + " --build-v12 "
                    + Quote(stagingRoot)
                    + " "
                    + Quote(blobPath)
                    + " --hardware-context "
                    + hardwareContextHex);
            }
            finally
            {
                try
                {
                    if (Directory.Exists(stagingRoot))
                        Directory.Delete(stagingRoot, true);
                }
                catch
                {
                }
            }
        }

        private static bool IsTrustKeyRole(string roleText)
        {
            string role = (roleText ?? string.Empty).Trim();

            return string.Equals(role, "trustkey", StringComparison.OrdinalIgnoreCase)
                || string.Equals(role, "consumer_loper", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsDemoOpenProfile(ProvisionProfile? profile)
        {
            if (profile == null)
                return false;

            return string.Equals(profile.Role, "demo_master", StringComparison.OrdinalIgnoreCase)
                && profile.DemoOpenMode
                && profile.ImplicitWorld
                && profile.Immutable;
        }

        private static string NormalizeRole(string roleText)
        {
            if (IsTrustKeyRole(roleText))
                return "trustkey";

            return (roleText ?? string.Empty).Trim();
        }

        private static void WriteTrustKeyPayload(string stagingRoot, ProvisionRequest request)
        {
            string bindingId = (request.MasterBindingId ?? string.Empty).Trim();
            string trustKeyPin = (request.TrustKeyPin ?? string.Empty).Trim();

            if (string.IsNullOrWhiteSpace(bindingId) || string.IsNullOrWhiteSpace(trustKeyPin))
                return;

            Directory.CreateDirectory(Path.Combine(stagingRoot, "trustkey"));

            File.WriteAllText(
                Path.Combine(stagingRoot, "trustkey", "binding.dat"),
                bindingId,
                Encoding.ASCII
            );

            File.WriteAllText(
                Path.Combine(stagingRoot, "trustkey", "pin.dat"),
                trustKeyPin,
                Encoding.ASCII
            );
        }

        private static void WriteMasterPayload(string stagingRoot)
        {
            Directory.CreateDirectory(Path.Combine(stagingRoot, "worlds"));

            File.WriteAllText(
                Path.Combine(stagingRoot, "worlds", "default.world"),
                "WORLD_PRESENCE_PROOF_V1",
                Encoding.ASCII);

            string pinPolicyText =
                "length_min=3" + Environment.NewLine +
                "length_max=10" + Environment.NewLine +
                "attempts_min=2" + Environment.NewLine +
                "attempts_max=10" + Environment.NewLine;

            File.WriteAllText(
                Path.Combine(stagingRoot, "worlds", "default.pinpolicy"),
                pinPolicyText,
                Encoding.ASCII);

            File.WriteAllText(
                Path.Combine(stagingRoot, "worlds", "default.pin"),
                "123456",
                Encoding.ASCII);

            Directory.CreateDirectory(Path.Combine(stagingRoot, "data"));
            Directory.CreateDirectory(Path.Combine(stagingRoot, "data", "state"));

            string attemptsStateText =
                "attempts_used=0" + Environment.NewLine +
                "locked=false" + Environment.NewLine;

            File.WriteAllText(
                Path.Combine(stagingRoot, "data", "state", "attempts.dat"),
                attemptsStateText,
                Encoding.ASCII);

            Directory.CreateDirectory(Path.Combine(stagingRoot, "data", "vault"));

            File.WriteAllText(
                Path.Combine(stagingRoot, "data", "vault", "test.bin"),
                "VSEC_VAULT_ENTRY_PROOF_V1",
                Encoding.ASCII);

            File.WriteAllText(
                Path.Combine(stagingRoot, "data", "vault", "document.txt"),
                "Geheim document inhoud",
                Encoding.ASCII);

            File.WriteAllBytes(
                Path.Combine(stagingRoot, "data", "vault", "keys.dat"),
                new byte[] { 0x01, 0x02, 0x03, 0x04 });
        }

        private static void WriteDemoOpenPayload(string stagingRoot, IReadOnlyCollection<string>? selectedApps)
        {
            Directory.CreateDirectory(Path.Combine(stagingRoot, "worlds"));
            File.WriteAllText(
                Path.Combine(stagingRoot, "worlds", "implicit_demo.world"),
                "DEMO_OPEN_IMPLICIT_WORLD_V1",
                Encoding.ASCII);

            string appsRoot = Path.Combine(stagingRoot, "app_packages");
            if (ShouldWriteDemoApp(selectedApps, "VSEC-Screener"))
                WriteDemoAppPackage(appsRoot, "VSEC-Screener", "PlayContent");
            if (ShouldWriteDemoApp(selectedApps, "VSEC-DataLens"))
                WriteDemoAppPackage(appsRoot, "VSEC-DataLens", "Query");
            if (ShouldWriteDemoApp(selectedApps, "VSEC-Notary"))
                WriteDemoAppPackage(appsRoot, "VSEC-Notary", "VerifyDocument");
            if (ShouldWriteDemoApp(selectedApps, "VSEC-Vault"))
                WriteDemoAppPackage(appsRoot, "VSEC-Vault", "OpenVault");

            if (ShouldWriteDemoApp(selectedApps, "VSEC-Notary"))
            {
                Directory.CreateDirectory(Path.Combine(stagingRoot, "data", "notary"));
                string anchorsJson = JsonSerializer.Serialize(
                    new
                    {
                        version = 1,
                        anchors = new[]
                        {
                            new
                            {
                                document_name = "demo_contract_alpha.pdf",
                                sha256 = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
                                anchored_at_utc = "2026-05-06T00:00:00.0000000Z",
                                anchor = "demo-anchor-001"
                            },
                            new
                            {
                                document_name = "demo_minutes_beta.docx",
                                sha256 = "a4f6498f8f2f6ef0cfb7e99d6f2e5f5e95e62e2f0f50701b9f28c84c6a9ef0c2",
                                anchored_at_utc = "2026-05-06T00:05:00.0000000Z",
                                anchor = "demo-anchor-002"
                            },
                            new
                            {
                                document_name = "demo_invoice_gamma.xlsx",
                                sha256 = "9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1eefbd38d0",
                                anchored_at_utc = "2026-05-06T00:10:00.0000000Z",
                                anchor = "demo-anchor-003"
                            }
                        }
                    },
                    new JsonSerializerOptions { WriteIndented = true });

                File.WriteAllText(
                    Path.Combine(stagingRoot, "data", "notary", "anchors.json"),
                    anchorsJson,
                    Encoding.ASCII);
            }
        }

        private static bool ShouldWriteDemoApp(IReadOnlyCollection<string>? selectedApps, string appName)
        {
            if (selectedApps == null || selectedApps.Count == 0)
                return false;

            return selectedApps.Any(app => string.Equals(app, appName, StringComparison.OrdinalIgnoreCase));
        }

        private static void WriteDemoAppPackage(string appsRoot, string appName, string intent)
        {
            string appRoot = Path.Combine(appsRoot, appName);
            Directory.CreateDirectory(appRoot);
            Directory.CreateDirectory(Path.Combine(appRoot, "resources"));

            string manifest = JsonSerializer.Serialize(
                new
                {
                    app_id = appName.ToLowerInvariant().Replace("-", "."),
                    app_name = appName,
                    app_version = "0.1.0",
                    capabilities = new[] { "READ", "DISPLAY" },
                    intents = new[] { intent },
                    ui_mode = string.Equals(appName, "VSEC-Screener", StringComparison.OrdinalIgnoreCase)
                        ? "Fullscreen"
                        : "Embedded"
                },
                new JsonSerializerOptions { WriteIndented = true });

            File.WriteAllText(Path.Combine(appRoot, "manifest.json"), manifest, Encoding.ASCII);
            File.WriteAllText(Path.Combine(appRoot, "app.bin"), appName + "_PLACEHOLDER_PACKAGE_V1", Encoding.ASCII);
        }

        private static string EnsureContainerBuilderBuilt(string projectPath)
        {
            string cacheRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "VSEC",
                "ToolCache",
                "ContainerBuilder");

            Directory.CreateDirectory(cacheRoot);

            string assemblyName = Path.GetFileNameWithoutExtension(projectPath);
            string outputDll = Path.Combine(cacheRoot, assemblyName + ".dll");

            RunProcess(
                "dotnet",
                "build " + Quote(projectPath) + " -c Release -o " + Quote(cacheRoot));

            if (!File.Exists(outputDll))
            {
                string fallbackDll = FindSingleDll(cacheRoot);
                if (!string.IsNullOrWhiteSpace(fallbackDll))
                    return fallbackDll;

                throw new InvalidOperationException("ContainerBuilder DLL not found after build: " + outputDll);
            }

            return outputDll;
        }

        private static string FindContainerBuilderProject(string repoRoot)
        {
            string[] candidates = new[]
            {
                Path.Combine(repoRoot, "tools_src", "Phase5.ContainerBuilder", "Phase5.ContainerBuilder.csproj"),
                Path.Combine(repoRoot, "tools", "Vsec.Tooling.ContainerBuilder", "Vsec.Tooling.ContainerBuilder.csproj"),
                Path.Combine(repoRoot, "src", "Vsec.Tooling.ContainerBuilder", "Vsec.Tooling.ContainerBuilder.csproj"),
                Path.Combine(repoRoot, "src", "Phase5.ContainerBuilder", "Phase5.ContainerBuilder.csproj")
            };

            foreach (string candidate in candidates)
            {
                if (File.Exists(candidate))
                    return candidate;
            }

            string[] allProjects = Directory.GetFiles(repoRoot, "*.csproj", SearchOption.AllDirectories);

            foreach (string project in allProjects)
            {
                string name = Path.GetFileName(project);

                if (string.Equals(name, "Phase5.ContainerBuilder.csproj", StringComparison.OrdinalIgnoreCase))
                    return project;

                if (string.Equals(name, "Vsec.Tooling.ContainerBuilder.csproj", StringComparison.OrdinalIgnoreCase))
                    return project;

                string full = project.Replace('/', '\\');

                if (full.IndexOf("ContainerBuilder", StringComparison.OrdinalIgnoreCase) >= 0)
                    return project;
            }

            throw new InvalidOperationException("ContainerBuilder project not found.");
        }

        private static string FindSingleDll(string folder)
        {
            string[] dlls = Directory.GetFiles(folder, "*.dll", SearchOption.TopDirectoryOnly);

            if (dlls.Length == 1)
                return dlls[0];

            foreach (string dll in dlls)
            {
                string name = Path.GetFileName(dll);

                if (name.IndexOf("ContainerBuilder", StringComparison.OrdinalIgnoreCase) >= 0)
                    return dll;

                if (name.IndexOf("Phase5", StringComparison.OrdinalIgnoreCase) >= 0)
                    return dll;
            }

            return string.Empty;
        }

        private static string FindRepoRoot()
        {
            string baseDir = AppContext.BaseDirectory;
            DirectoryInfo? current = new DirectoryInfo(baseDir);

            while (current != null)
            {
                string srcPath = Path.Combine(current.FullName, "src");
                if (Directory.Exists(srcPath))
                    return current.FullName;

                current = current.Parent;
            }

            throw new InvalidOperationException("Repository root not found.");
        }

        private static string ResolveUsbIdForDisk(int diskNumber)
        {
            string query = "SELECT DeviceID, PNPDeviceID, Index FROM Win32_DiskDrive WHERE Index = " + diskNumber;
            using ManagementObjectSearcher searcher = new ManagementObjectSearcher(query);
            using ManagementObjectCollection results = searcher.Get();

            foreach (ManagementObject disk in results.OfType<ManagementObject>())
            {
                string pnpDeviceId = Convert.ToString(disk["PNPDeviceID"]) ?? string.Empty;
                if (string.IsNullOrWhiteSpace(pnpDeviceId))
                    continue;

                string usbId = SanitizeUsbId(pnpDeviceId);
                if (!string.IsNullOrWhiteSpace(usbId))
                    return usbId;
            }

            return string.Empty;
        }

        private static bool IsDebugLogEnabled()
        {
            string? value = Environment.GetEnvironmentVariable("VSEC_DEBUG_LOG");
            return string.Equals(value, "1", StringComparison.OrdinalIgnoreCase)
                || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase)
                || string.Equals(value, "yes", StringComparison.OrdinalIgnoreCase);
        }

        private static string SanitizeUsbId(string pnpDeviceId)
        {
            if (string.IsNullOrWhiteSpace(pnpDeviceId))
                return string.Empty;

            string value = pnpDeviceId.Trim().ToUpperInvariant();

            int lastSlash = value.LastIndexOf('\\');
            if (lastSlash >= 0 && lastSlash < value.Length - 1)
                value = value.Substring(lastSlash + 1);

            int amp = value.IndexOf('&');
            if (amp > 0)
                value = value.Substring(0, amp);

            return value.Trim();
        }

        private static void Validate(string uxRoot, string dataRoot, ProvisionProfile profile)
        {
            string launcherBaseName = GetLauncherBaseName(profile.Role);
            string exePath = Path.Combine(
                uxRoot,
                string.Equals(launcherBaseName, "Start", StringComparison.OrdinalIgnoreCase)
                    ? "Start.exe"
                    : launcherBaseName + ".exe");
            string blobPath = Path.Combine(dataRoot, GetBlobFileName(profile.Role));

            if (!File.Exists(exePath))
                throw new InvalidOperationException("Provision validation failed: launcher missing: " + exePath);

            if (!File.Exists(blobPath))
                throw new InvalidOperationException("Provision validation failed: blob missing: " + blobPath);
        }

        private static void RunProcess(string fileName, string arguments)
        {
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using Process process = new Process();
            process.StartInfo = psi;
            process.Start();

            string stdout = process.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();

            process.WaitForExit();

            if (process.ExitCode != 0)
            {
                string message =
                    "Process failed: " + fileName + " " + arguments + Environment.NewLine +
                    stdout + Environment.NewLine +
                    stderr;

                throw new InvalidOperationException(message.Trim());
            }
        }

        // Product-key patch: the storage context goes to the media tool on its standard input (with
        // --hardware-context-stdin), not on its command line, which other processes can read and which RunProcess
        // repeats in its error message. Output and errors are passed on with the context removed. The DataLense packs
        // get a sealed manifest (--seal-manifest), as the repaired writer of E39 to E42 writes them.
        private static void RunProcessWithContextOnStdin(string fileName, string arguments, string contextHex)
        {
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using Process process = new Process();
            process.StartInfo = psi;
            process.Start();
            var stdoutTask = process.StandardOutput.ReadToEndAsync();
            var stderrTask = process.StandardError.ReadToEndAsync();
            process.StandardInput.WriteLine(contextHex);
            process.StandardInput.Close();
            process.WaitForExit();

            if (process.ExitCode != 0)
            {
                string message =
                    "Process failed: " + fileName + " " + arguments + Environment.NewLine +
                    stdoutTask.Result + Environment.NewLine +
                    stderrTask.Result;
                throw new InvalidOperationException(message.Replace(contextHex, "[context]", StringComparison.OrdinalIgnoreCase).Trim());
            }
        }

        private static string Quote(string value)
        {
            return "\"" + (value ?? string.Empty) + "\"";
        }
    }
}
