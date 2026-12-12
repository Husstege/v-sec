using System;
using System.Collections.Generic;
using System.Management;
using Vsec.Runtime.Security;

namespace Vsec.Runtime
{
    // Productie-implementatie van IUsbContextSource.
    // Drive-letter en volume-GUID input lopen allebei via IOCTL naar dezelfde fysieke disk.
    internal sealed class UsbContextSourceWmi : IUsbContextSource
    {
        private readonly string _sanitizedUsbId;
        private readonly uint _diskSignature;
        private readonly List<WmiVolumeInfo> _volumes;

        public UsbContextSourceWmi(string drivePathOrLetter)
        {
            if (string.IsNullOrWhiteSpace(drivePathOrLetter))
                throw new ArgumentException("Drive path required", nameof(drivePathOrLetter));

            string root = UsbContext.NormalizeDriveRoot(drivePathOrLetter);

            UsbContext usb = UsbContext.Detect(root);
            if (string.IsNullOrWhiteSpace(usb.SanitizedUsbId))
                throw new InvalidOperationException($"FAIL_CLOSED: SanitizedUsbId niet beschikbaar voor drive {drivePathOrLetter}");

            _sanitizedUsbId = usb.SanitizedUsbId!;

            uint diskNumber = VolumeDeviceInterop.GetDiskNumber(root);

            // Removable USB disks can expose Win32_DiskDrive.Signature as
            // host-local/synthetic state on some Windows installations. A VSEC
            // master must remain portable across machines, so the live USB
            // hardware-context does not bind to that WMI field.
            _diskSignature = 0u;
            _volumes = GetVolumesOnDisk(diskNumber);
        }

        public string SanitizedUsbId => _sanitizedUsbId;
        public uint DiskSignature => _diskSignature;
        public IReadOnlyList<IVolumeInfo> Volumes => _volumes;

        private static List<WmiVolumeInfo> GetVolumesOnDisk(uint diskNumber)
        {
            var result = new List<WmiVolumeInfo>();

            foreach (VolumeDeviceInterop.VolumeInfo volume in VolumeDeviceInterop.GetVolumesOnDisk(diskNumber))
            {
                result.Add(new WmiVolumeInfo(volume.Label, volume.SerialNumber));
            }

            return result;
        }

        private sealed class WmiVolumeInfo : IVolumeInfo
        {
            public string VolumeName { get; }
            public uint SerialNumber { get; }

            public WmiVolumeInfo(string volumeName, uint serialNumber)
            {
                VolumeName = volumeName ?? string.Empty;
                SerialNumber = serialNumber;
            }
        }
    }
}
