using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;

namespace Vsec.Bootstrapper
{
    // H1E.1/A: de runtime wordt per sessie uitgepakt naar host %TEMP%, zonder
    // cache-hergebruik. Bij bootstrapper-start en na runtime-exit ruimen we best-effort op.
    internal static class PayloadExtractor
    {
        internal sealed record ExtractResult(string ExtractDirectory, string RuntimeExePath);

        internal static ExtractResult EnsureExtracted(
            RuntimeManifest manifest,
            byte[] zipBytes,
            string payloadZipSha256,
            string vsecRoot)
        {
            string extractRoot = CreateExtractRoot(payloadZipSha256);
            Directory.CreateDirectory(extractRoot);

            try
            {
                ExtractZip(zipBytes, extractRoot);
                VerifyExtractedFiles(extractRoot, manifest);
            }
            catch
            {
                CleanupDirectory(extractRoot);
                throw;
            }

            string runtimeExe = FindRuntimeExe(extractRoot);
            return new ExtractResult(extractRoot, runtimeExe);
        }

        internal static string CreateExtractRoot(string payloadZipSha256)
        {
            string hashPrefix = payloadZipSha256[..Math.Min(16, payloadZipSha256.Length)];
            return Path.Combine(GetTempRuntimeRoot(), "runtime-" + hashPrefix + "-" + Guid.NewGuid().ToString("N"));
        }

        internal static string GetTempRuntimeRoot()
        {
            return Path.Combine(Path.GetTempPath(), "VSEC");
        }

        internal static void CleanupPreviousExtracts()
        {
            string root = GetTempRuntimeRoot();
            if (!Directory.Exists(root)) return;

            foreach (string dir in Directory.GetDirectories(root, "runtime-*"))
                CleanupDirectory(dir);
        }

        internal static void CleanupDirectory(string dir)
        {
            try { Directory.Delete(dir, recursive: true); }
            catch { /* best-effort */ }
        }

        private static void ExtractZip(byte[] zipBytes, string targetDir)
        {
            using var ms = new MemoryStream(zipBytes);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read, leaveOpen: false);

            foreach (var entry in zip.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name)) continue;

                string destPath = Path.Combine(targetDir,
                    entry.FullName.Replace('/', Path.DirectorySeparatorChar));

                Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);

                using var entryStream = entry.Open();
                using var fileStream = new FileStream(destPath, FileMode.Create, FileAccess.Write);
                entryStream.CopyTo(fileStream);
            }
        }

        private static void VerifyExtractedFiles(string extractRoot, RuntimeManifest manifest)
        {
            foreach (var (relativePath, expectedHash) in manifest.PerFileSha256)
            {
                string fullPath = Path.Combine(extractRoot, relativePath.Replace('/', Path.DirectorySeparatorChar));
                if (!File.Exists(fullPath))
                    throw new RuntimeBlobException($"Runtime-payload mist bestand: {relativePath}");

                byte[] actualHash = SHA256.HashData(File.ReadAllBytes(fullPath));
                string actualHex = Convert.ToHexString(actualHash).ToLowerInvariant();

                if (!string.Equals(actualHex, expectedHash, StringComparison.OrdinalIgnoreCase))
                    throw new RuntimeBlobException($"Runtime-payload hash mismatch voor: {relativePath}");
            }
        }

        private static string FindRuntimeExe(string extractRoot)
        {
            string exePath = Path.Combine(extractRoot, "Start.exe");
            if (File.Exists(exePath)) return exePath;

            foreach (string exe in Directory.GetFiles(extractRoot, "*.exe"))
                return exe;

            throw new RuntimeBlobException(
                $"Geen uitvoerbaar bestand gevonden in runtime-extract: {extractRoot}");
        }
    }
}
