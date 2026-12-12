using System;
using System.Collections.Generic;
using System.Management;
using Vsec.Runtime.Security;

namespace Vsec.Runtime
{
    internal sealed class UsbContext
    {
        public string? DeviceId { get; private set; }
        public string? PnpDeviceId { get; private set; }
        public string? SerialCandidate { get; private set; }
        public string? SanitizedUsbId { get; private set; }
        public string? Model { get; private set; }
        public string? InterfaceType { get; private set; }

        private const string LabelVsec = "VSEC";
        private const uint ProductSaltVsec = 0x56534543;

        internal static HardwareContext BuildHardwareContext(IUsbContextSource source)
        {
            if (source == null)
                throw new ArgumentNullException(nameof(source));

            IReadOnlyList<IVolumeInfo> volumes = source.Volumes;

            uint? serial = null;

            foreach (IVolumeInfo vol in volumes)
            {
                string label = vol.VolumeName;

                if (string.Equals(label, LabelVsec, StringComparison.Ordinal))
                {
                    if (serial.HasValue)
                        throw new VolumeLabelViolationException(
                            $"Duplicate label '{LabelVsec}' - TRUSTKEY_BLOB_CORRUPT");
                    serial = vol.SerialNumber;
                }
            }

            if (!serial.HasValue)
                throw new VolumeLabelViolationException(
                    $"Volume '{LabelVsec}' niet gevonden - TRUSTKEY_BLOB_CORRUPT");

            return new HardwareContext(
                sanitizedUsbId: source.SanitizedUsbId,
                diskSignature: source.DiskSignature,
                volumeSerialUx: serial.Value,
                volumeSerialData: ProductSaltVsec);
        }

        public static UsbContext Detect(string drivePathOrLetter)
        {
            var ctx = new UsbContext();

            try
            {
                if (string.IsNullOrWhiteSpace(drivePathOrLetter))
                    return ctx;

                string? physicalDeviceId = ResolvePhysicalDeviceId(drivePathOrLetter);
                if (string.IsNullOrWhiteSpace(physicalDeviceId))
                    return ctx;

                string diskQuery =
                    "SELECT DeviceID, PNPDeviceID, Model, InterfaceType FROM Win32_DiskDrive " +
                    "WHERE DeviceID='" + physicalDeviceId.Replace("\\", "\\\\") + "'";

                using var diskSearcher = new ManagementObjectSearcher(diskQuery);

                foreach (ManagementObject disk in diskSearcher.Get())
                {
                    ctx.DeviceId = disk["DeviceID"]?.ToString();
                    ctx.PnpDeviceId = disk["PNPDeviceID"]?.ToString();
                    ctx.Model = disk["Model"]?.ToString();
                    ctx.InterfaceType = disk["InterfaceType"]?.ToString();

                    if (!string.IsNullOrWhiteSpace(ctx.PnpDeviceId))
                    {
                        string[] parts = ctx.PnpDeviceId.Split('\\');
                        if (parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2]))
                            ctx.SerialCandidate = parts[2];
                    }

                    ctx.SanitizedUsbId = NormalizeSerialCandidate(ctx.SerialCandidate);

                    return ctx;
                }
            }
            catch
            {
            }

            return ctx;
        }

        internal static string? NormalizeSerialCandidate(string? serialCandidate)
        {
            if (string.IsNullOrWhiteSpace(serialCandidate))
                return null;

            string s = serialCandidate.Trim().ToUpperInvariant();

            // Windows/driver stacks may append instance suffixes such as &0 or other
            // host-local material. The VSEC canonical USB identity is the first
            // 24 characters of the device serial component.
            int suffixIndex = s.IndexOf('&');
            if (suffixIndex >= 0)
                s = s.Substring(0, suffixIndex);

            if (s.Length < 24)
                return null;

            string candidate = s.Substring(0, 24);
            for (int i = 0; i < candidate.Length; i++)
            {
                char c = candidate[i];
                bool isHex =
                    (c >= '0' && c <= '9') ||
                    (c >= 'A' && c <= 'F');

                if (!isHex)
                    return null;
            }

            return candidate;
        }

        internal static string? ResolvePhysicalDeviceId(string drivePathOrLetter)
        {
            if (string.IsNullOrWhiteSpace(drivePathOrLetter))
                return null;

            string root = NormalizeDriveRoot(drivePathOrLetter);
            if (!VolumeDeviceInterop.TryGetDiskNumber(root, out uint diskNumber))
                return null;

            return @"\\.\" + "PHYSICALDRIVE" + diskNumber;
        }

        internal static string NormalizeDriveRoot(string drivePathOrLetter)
        {
            if (string.IsNullOrWhiteSpace(drivePathOrLetter))
                return string.Empty;

            string s = drivePathOrLetter.Trim();

            if (s.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
            {
                if (!s.EndsWith("\\", StringComparison.Ordinal))
                    s += "\\";
                return s;
            }

            if (s.EndsWith("\\", StringComparison.Ordinal))
                s = s.Substring(0, s.Length - 1);

            if (s.Length == 2 && s[1] == ':')
                return s;

            if (s.Length == 1 && char.IsLetter(s[0]))
                return s + ":";

            return s;
        }
    }
}
