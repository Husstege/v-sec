# E60 release preparation

This preview uses the same service, client source logic, benchmark code, protocol, 85-file E59 inventory and 11 recorded result files as the initial local build. The .NET client package was rebuilt with debug symbols disabled to remove the development machine path. Its packaging metadata and attribution files were updated. The measurements predate that packaging change. The distribution adds English results, dependency information and an explicit list of reviewed result files for Git.

In a separate copy of the kit, rebuild the .NET client from the E60 root with the following PowerShell command.

```powershell
dotnet pack sdk/dotnet/Vsec.csproj -c Release -p:RestoreSources="$PWD/offline" -p:RestoreLockedMode=true -p:NuGetAudit=false -o .runtime/repack
```

This offline command disables the online NuGet advisory check. The package checksum may differ between builds. Keep your own builds separate from the archived distribution. No new hardware trial or independent replication is implied.
