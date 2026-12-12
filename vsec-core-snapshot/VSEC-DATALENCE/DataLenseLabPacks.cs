using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Mother.Core.Services;

namespace Vsec.Apps.DataLense;

internal static class DataLenseLabPacks
{
    private const string DefaultLabHardwareContextHex = "E0D55EA5749C19B0E9DC0164CFBC6B0E628D4A47E4A9BE2200000000";

    public static string LabHardwareContextHex => ResolveLabHardwareContextHex();

    public static readonly string CustomersByCity256Kb =
        PackPath("vsec_customers_by_city_256kb");

    public static readonly string RevenueByMonth256Kb =
        PackPath("vsec_revenue_by_month_256kb");

    public static readonly string RevenueByCity256Kb =
        PackPath("vsec_revenue_by_city_256kb");

    public static readonly string RevenueByPostcode4256Kb =
        PackPath("vsec_revenue_by_postcode4_256kb");

    public static readonly string OpenInvoicesByCity256Kb =
        PackPath("vsec_open_invoices_by_city_256kb");

    public static readonly string CustomersByCityGender256Kb =
        PackPath("vsec_customers_by_city_gender_256kb");

    public static readonly string CustomersCityAgeGenderCube16Mb =
        PackPath("vsec_customers_city_age_gender_cube_16mb");

    public static readonly string RevenueCityMonthSubscriptionCube16Mb =
        PackPath("vsec_revenue_city_month_subscription_cube_16mb");

    public static readonly string OpenInvoicesCityAgingSegmentCube16Mb =
        PackPath("vsec_open_invoices_city_aging_segment_cube_16mb");

    public static string CustomerContext256Kb(string customerId) =>
        PackPath("vsec_customer_context_" + customerId + "_256kb");

    public static string CustomerShard25k(string customerId)
    {
        int numericId = int.Parse(customerId, System.Globalization.CultureInfo.InvariantCulture);
        int shardStart = numericId / 25000 * 25000;
        int shardEnd = shardStart + 24999;
        return PackPath(
            "vsec_customer_shard_"
            + shardStart.ToString("D8", System.Globalization.CultureInfo.InvariantCulture)
            + "_"
            + shardEnd.ToString("D8", System.Globalization.CultureInfo.InvariantCulture)
            + "_25k_16mb");
    }

    public static string InvoiceContext256Kb(string customerId) =>
        PackPath("vsec_invoice_context_" + customerId + "_256kb");

    public static string InvoiceDetail256Kb(string customerId, string invoiceKey) =>
        PackPath("vsec_invoice_detail_" + customerId + "_" + invoiceKey + "_256kb");

    public static string InvoiceSummaryShard(string customerId)
    {
        int numericId = int.Parse(customerId, System.Globalization.CultureInfo.InvariantCulture);
        int shardStart = numericId / 5000 * 5000;
        int shardEnd = shardStart + 4999;
        return PackPath(
            "vsec_invoice_summary_shard_"
            + shardStart.ToString("D8", System.Globalization.CultureInfo.InvariantCulture)
            + "_"
            + shardEnd.ToString("D8", System.Globalization.CultureInfo.InvariantCulture)
            + "_5k_16mb");
    }

    public static string InvoiceDetailShard(string customerId)
    {
        int numericId = int.Parse(customerId, System.Globalization.CultureInfo.InvariantCulture);
        int shardStart = numericId / 1000 * 1000;
        int shardEnd = shardStart + 999;
        return PackPath(
            "vsec_invoice_detail_shard_"
            + shardStart.ToString("D8", System.Globalization.CultureInfo.InvariantCulture)
            + "_"
            + shardEnd.ToString("D8", System.Globalization.CultureInfo.InvariantCulture)
            + "_1k_16mb");
    }

    public static string InvoiceDetailChunkLocator16Mb =>
        PackPath("vsec_invoice_detail_chunk_locator_16mb");

    public static string InvoiceIndexed8Root =>
        Environment.GetEnvironmentVariable("VSEC_DATALENSE_INDEXED8_ROOT") ?? LabRoot;

    public static string InvoiceIndexed8SourceRoot =>
        PackPathAtRoot(InvoiceIndexed8Root, "vsec_full_telnova_facturen_indexed_8mb");

    public static string InvoiceIndexed8ChunkLocator16Mb =>
        PackPathAtRoot(InvoiceIndexed8Root, "vsec_invoice_indexed8_chunk_locator_16mb");

    public static string InvoiceIndexed8CustomerLocatorCatalog16Mb =>
        PackPathAtRoot(InvoiceIndexed8Root, "vsec_invoice_indexed8_customer_locator_catalog_16mb");

    public static string InvoiceIndexed8CustomerLocatorShard(string packName) =>
        PackPathAtRoot(InvoiceIndexed8Root, packName);

    public static string InvoiceIndexed8Chunk(string chunkName) =>
        Path.Combine(InvoiceIndexed8SourceRoot, "chunks", chunkName);

    public static string CustomerSearch256Kb(string searchKey) =>
        PackPath("vsec_customer_search_" + searchKey + "_256kb");

    public static string CustomerDirectoryTokenShard16Mb(string tokenPrefix) =>
        PackPath("vsec_customer_directory_token_shard_" + tokenPrefix.ToLowerInvariant() + "_16mb");

    public static string RevenueCityMonth256Kb(string period, string cityKey) =>
        PackPath("vsec_revenue_city_month_" + period + "_" + cityKey + "_256kb");

    public static string CustomersCityGenderMinAge256Kb(string key) =>
        PackPath("vsec_customers_city_gender_min_age_" + key + "_256kb");

    public static string CustomersCityGenderMinAgeFloor256Kb(int minAge) =>
        PackPath("vsec_customers_city_gender_min_age_" + minAge.ToString(System.Globalization.CultureInfo.InvariantCulture) + "_256kb");

    public static string CustomersCityAgeBand256Kb(int minAge, int maxAge) =>
        PackPath(
            "vsec_customers_city_age_band_"
            + minAge.ToString(System.Globalization.CultureInfo.InvariantCulture)
            + "_"
            + maxAge.ToString(System.Globalization.CultureInfo.InvariantCulture)
            + "_256kb");

    public static string IndexRoot =>
        Environment.GetEnvironmentVariable("VSEC_DATALENSE_INDEX_ROOT")
        ?? ResolveDefaultIndexRoot();

    public static string CustomerDirectoryIndex =>
        Path.Combine(IndexRoot, "customer_directory.csv");

    public static string CustomerDirectoryTokenIndex =>
        Path.Combine(IndexRoot, "customer_directory_tokens.csv");

    public static string CustomerDirectoryTokenShardRoot =>
        Path.Combine(IndexRoot, "customer_directory_token_shards");

    public static string CustomerCardProjectionShardRoot =>
        Path.Combine(IndexRoot, "customer_card_projection_shards");

    public static bool AllowPlaintextCustomerCardProjection =>
        string.Equals(
            Environment.GetEnvironmentVariable("VSEC_DATALENSE_ALLOW_PLAINTEXT_CARD_PROJECTION"),
            "1",
            StringComparison.Ordinal);

    public static string LabRoot => Path.Combine(
        Environment.GetEnvironmentVariable("VSEC_DATALENSE_LAB_ROOT") ?? @"C:\vsec5\TESTMAP\DATALENSE_LAB_INDEX_v03");

    private static string PackPath(string logicalName) => PackPathAtRoot(LabRoot, logicalName);

    private static string PackPathAtRoot(string root, string logicalName)
    {
        IReadOnlyDictionary<string, string> map = LoadPackMap(root);
        return Path.Combine(root, map.TryGetValue(logicalName, out string? physicalName) ? physicalName : logicalName);
    }

    private static IReadOnlyDictionary<string, string> LoadPackMap(string root)
    {
        string catalogPath = Path.Combine(root, "dl-pack-catalog.blob");
        if (!File.Exists(catalogPath))
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(ResolveLabHardwareContextHex());
        try
        {
            byte[] payload = VsecChunkCrypto.DecryptSinglePayload(File.ReadAllBytes(catalogPath), hardwareContext);
            try
            {
                return JsonSerializer.Deserialize<Dictionary<string, string>>(payload)
                    ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hardwareContext);
        }
    }

    public static string PythonExe =>
        Environment.GetEnvironmentVariable("VSEC_DATALENSE_PYTHON")
        ?? (IsExplicitCarrierRuntime
            ? string.Empty
            : @"C:\Users\husst\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe");

    public static string DynamicIndexBuilderScript =>
        Environment.GetEnvironmentVariable("VSEC_DATALENSE_DYNAMIC_INDEX_BUILDER")
        ?? (IsExplicitCarrierRuntime
            ? string.Empty
            : @"C:\vsec5\TESTMAP\DATALENSE_DATASET_V03\build_dynamic_index_v03.py");

    public static string PythonPath =>
        Environment.GetEnvironmentVariable("VSEC_DATALENSE_PYTHONPATH")
        ?? (IsExplicitCarrierRuntime
            ? string.Empty
            : @"C:\Users\husst\ai_toolkit\.venv\Lib\site-packages");

    public static bool DynamicIndexBuilderEnabled =>
        string.Equals(
            Environment.GetEnvironmentVariable("VSEC_DATALENSE_ENABLE_DYNAMIC_BUILDER"),
            "1",
            StringComparison.Ordinal);

    internal static bool IsExplicitCarrierRuntime
    {
        get
        {
            string? labRoot = Environment.GetEnvironmentVariable("VSEC_DATALENSE_LAB_ROOT");
            return !string.IsNullOrWhiteSpace(labRoot)
                && !labRoot.StartsWith(@"C:\vsec5\", StringComparison.OrdinalIgnoreCase);
        }
    }

    private static string ResolveLabHardwareContextHex()
    {
        string? explicitContext = Environment.GetEnvironmentVariable("VSEC_DATALENSE_HARDWARE_CONTEXT_HEX");
        if (!string.IsNullOrWhiteSpace(explicitContext))
            return explicitContext;

        string? carrierContext = TryComputeCarrierHardwareContextHex();
        if (!string.IsNullOrWhiteSpace(carrierContext))
            return carrierContext;

        if (IsExplicitCarrierRuntime)
            throw new InvalidOperationException("Cannot resolve VSEC DataLense hardware context from this carrier.");

        return DefaultLabHardwareContextHex;
    }

    private static string ResolveDefaultIndexRoot()
    {
        string labRoot = Path.GetFullPath(LabRoot);
        DirectoryInfo? lab = new(labRoot);
        DirectoryInfo? runtime = lab.Parent;
        DirectoryInfo? dataLens = runtime?.Parent;
        if (dataLens is not null
            && string.Equals(lab.Name, "lab", StringComparison.OrdinalIgnoreCase)
            && string.Equals(runtime?.Name, "runtime", StringComparison.OrdinalIgnoreCase)
            && string.Equals(dataLens.Name, "DataLens", StringComparison.OrdinalIgnoreCase))
        {
            return Path.Combine(dataLens.FullName, "indexes");
        }

        return Path.Combine(labRoot, "indexes");
    }

    private static string? TryComputeCarrierHardwareContextHex()
    {
        string? labRoot = Environment.GetEnvironmentVariable("VSEC_DATALENSE_LAB_ROOT");
        if (string.IsNullOrWhiteSpace(labRoot))
            return null;

        string? carrierRoot = TryResolveCarrierRootFromLabRoot(labRoot);
        if (string.IsNullOrWhiteSpace(carrierRoot))
            return null;

        try
        {
            return ProvisionEngine.ComputeHardwareContextHexForCarrier(carrierRoot);
        }
        catch
        {
            return null;
        }
    }

    private static string? TryResolveCarrierRootFromLabRoot(string labRoot)
    {
        DirectoryInfo? current = new DirectoryInfo(Path.GetFullPath(labRoot));

        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "vsec.blob"))
                || File.Exists(Path.Combine(current.FullName, "Start.exe")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        return null;
    }
}
