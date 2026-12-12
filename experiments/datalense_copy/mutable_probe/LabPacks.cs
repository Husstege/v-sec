// Stand-in for DataLenseLabPacks, which is not in the snapshot: the probe only needs the lab root and the context.
namespace Vsec.Apps.DataLense;

internal static class DataLenseLabPacks
{
    public static string LabRoot => Environment.GetEnvironmentVariable("DL_LAB_ROOT")!;
    public static string LabHardwareContextHex => Environment.GetEnvironmentVariable("DL_LAB_CONTEXT")!;
}
