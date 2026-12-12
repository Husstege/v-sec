using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Vsec.Apps.DataLense;

internal sealed record MicroLlemBuildResult(
    string Intent,
    bool Built,
    bool AlreadyExisted,
    long ElapsedMilliseconds,
    string Output);

internal sealed class PortableMicroLlemIndexUnavailableException : InvalidOperationException
{
    public PortableMicroLlemIndexUnavailableException(string intent, string packDir)
        : base("microLLEM-projectie niet meegeleverd op deze carrier: " + intent + " (" + packDir + ")")
    {
        Intent = intent;
        PackDir = packDir;
    }

    public string Intent { get; }

    public string PackDir { get; }
}

internal sealed class MicroLlemIndexBuilder
{
    public bool IndexExists(string packDir)
    {
        return VsecIndexPackReader.ManifestExists(packDir);
    }

    public MicroLlemBuildResult EnsureRevenueByPostcode4()
    {
        return EnsureIndex("revenue_by_postcode4", DataLenseLabPacks.RevenueByPostcode4256Kb);
    }

    public MicroLlemBuildResult EnsureOpenInvoicesByCity()
    {
        return EnsureIndex("open_invoices_by_city", DataLenseLabPacks.OpenInvoicesByCity256Kb);
    }

    public MicroLlemBuildResult EnsureCustomersByCityGender()
    {
        return EnsureIndex("customers_by_city_gender", DataLenseLabPacks.CustomersByCityGender256Kb);
    }

    public MicroLlemBuildResult EnsureCustomerContext(string customerId)
    {
        string normalized = NormalizeCustomerId(customerId);
        return EnsureIndex(
            "customer_context_by_id",
            DataLenseLabPacks.CustomerContext256Kb(normalized),
            ("--customer-id", normalized));
    }

    public MicroLlemBuildResult EnsureInvoiceContext(string customerId)
    {
        string normalized = NormalizeCustomerId(customerId);
        return EnsureIndex(
            "invoice_context_by_customer",
            DataLenseLabPacks.InvoiceContext256Kb(normalized),
            ("--customer-id", normalized));
    }

    public MicroLlemBuildResult EnsureInvoiceDetail(string customerId, string invoiceRef)
    {
        string normalizedCustomer = NormalizeCustomerId(customerId);
        string normalizedInvoice = NormalizeInvoiceRef(invoiceRef);
        string key = InvoiceDetailKey(normalizedCustomer, normalizedInvoice);
        return EnsureIndex(
            "invoice_detail_by_id",
            DataLenseLabPacks.InvoiceDetail256Kb(normalizedCustomer, key),
            ("--customer-id", normalizedCustomer),
            ("--invoice-ref", normalizedInvoice));
    }

    public MicroLlemBuildResult EnsureCustomerSearch(string nameQuery)
    {
        string normalized = NormalizeSearchQuery(nameQuery);
        string key = CustomerSearchKey(normalized);
        return EnsureIndex(
            "customer_search_by_name",
            DataLenseLabPacks.CustomerSearch256Kb(key),
            ("--name-query", normalized));
    }

    public MicroLlemBuildResult EnsureRevenueByCityMonth(string city, string period)
    {
        string normalizedCity = NormalizeCity(city);
        string normalizedPeriod = NormalizePeriod(period);
        string key = CityKey(normalizedCity);
        return EnsureIndex(
            "revenue_by_city_month",
            DataLenseLabPacks.RevenueCityMonth256Kb(normalizedPeriod, key),
            ("--city", normalizedCity),
            ("--period", normalizedPeriod));
    }

    public MicroLlemBuildResult EnsureCustomersByCityGenderMinAge(string city, string gender, int minAge)
    {
        string normalizedCity = NormalizeCity(city);
        string normalizedGender = NormalizeGender(gender);
        if (minAge is < 0 or > 120)
            throw new InvalidOperationException("Invalid minimum age.");

        string key = CityGenderMinAgeKey(normalizedCity, normalizedGender, minAge);
        return EnsureIndex(
            "customers_by_city_gender_min_age",
            DataLenseLabPacks.CustomersCityGenderMinAge256Kb(key),
            ("--city", normalizedCity),
            ("--gender", normalizedGender),
            ("--min-age", minAge.ToString(CultureInfo.InvariantCulture)));
    }

    public MicroLlemBuildResult EnsureCustomersByCityGenderMinAgeFloor(int minAge)
    {
        if (minAge is < 0 or > 120)
            throw new InvalidOperationException("Invalid minimum age.");

        return EnsureIndex(
            "customers_by_city_gender_min_age_floor",
            DataLenseLabPacks.CustomersCityGenderMinAgeFloor256Kb(minAge),
            ("--min-age", minAge.ToString(CultureInfo.InvariantCulture)));
    }

    public MicroLlemBuildResult EnsureCustomersByCityAgeBand(int minAge, int maxAge)
    {
        if (minAge is < 0 || maxAge is > 120 || minAge > maxAge)
            throw new InvalidOperationException("Invalid age band.");

        return EnsureIndex(
            "customers_by_city_age_band",
            DataLenseLabPacks.CustomersCityAgeBand256Kb(minAge, maxAge),
            ("--min-age", minAge.ToString(CultureInfo.InvariantCulture)),
            ("--max-age", maxAge.ToString(CultureInfo.InvariantCulture)));
    }

    public MicroLlemBuildResult EnsureCustomersByCityAgeGenderCube()
    {
        return EnsureIndex(
            "customers_by_city_age_gender_cube",
            DataLenseLabPacks.CustomersCityAgeGenderCube16Mb);
    }

    public MicroLlemBuildResult EnsureRevenueByCityMonthSubscriptionCube()
    {
        return EnsureIndex(
            "revenue_by_city_month_subscription_cube",
            DataLenseLabPacks.RevenueCityMonthSubscriptionCube16Mb);
    }

    public MicroLlemBuildResult EnsureOpenInvoicesByCityAgingSegmentCube()
    {
        return EnsureIndex(
            "open_invoices_by_city_aging_segment_cube",
            DataLenseLabPacks.OpenInvoicesCityAgingSegmentCube16Mb);
    }

    public static string CustomerSearchKey(string nameQuery)
    {
        string normalized = NormalizeSearchQuery(nameQuery);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash).ToLowerInvariant()[..12];
    }

    public static string CityKey(string city)
    {
        string normalized = NormalizeCity(city);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized.ToLowerInvariant()));
        return Convert.ToHexString(hash).ToLowerInvariant()[..10];
    }

    public static string CityGenderMinAgeKey(string city, string gender, int minAge)
    {
        string normalized = NormalizeCity(city).ToLowerInvariant()
            + "|"
            + NormalizeGender(gender)
            + "|"
            + minAge.ToString(CultureInfo.InvariantCulture);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash).ToLowerInvariant()[..12];
    }

    public static string InvoiceDetailKey(string customerId, string invoiceRef)
    {
        string normalized = NormalizeCustomerId(customerId)
            + "|"
            + NormalizeInvoiceRef(invoiceRef);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash).ToLowerInvariant()[..12];
    }

    public static string NormalizeInvoiceRef(string value)
    {
        string normalized = value.Trim().ToUpperInvariant();
        if (normalized.Length < 3 || normalized.Length > 40 || !Regex.IsMatch(normalized, "^[A-Z0-9\\-]+$"))
            throw new InvalidOperationException("Invalid invoice reference.");
        return normalized;
    }

    private MicroLlemBuildResult EnsureIndex(string intent, string packDir, params (string Name, string Value)[] extraArgs)
    {
        if (IndexExists(packDir))
        {
            return new MicroLlemBuildResult(
                intent,
                Built: false,
                AlreadyExisted: true,
                ElapsedMilliseconds: 0,
                Output: "Index already exists: " + packDir);
        }

        if (!DataLenseLabPacks.DynamicIndexBuilderEnabled)
        {
            throw new PortableMicroLlemIndexUnavailableException(intent, packDir);
        }

        string python = DataLenseLabPacks.PythonExe;
        string script = DataLenseLabPacks.DynamicIndexBuilderScript;
        if (!File.Exists(python))
            throw new InvalidOperationException("microLLEM Python runtime not found: " + python);
        if (!File.Exists(script))
            throw new InvalidOperationException("microLLEM index builder script not found: " + script);

        Directory.CreateDirectory(DataLenseLabPacks.LabRoot);
        var startInfo = new ProcessStartInfo
        {
            FileName = python,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        startInfo.Environment["PYTHONPATH"] = DataLenseLabPacks.PythonPath;

        startInfo.ArgumentList.Add(script);
        startInfo.ArgumentList.Add("--intent");
        startInfo.ArgumentList.Add(intent);
        startInfo.ArgumentList.Add("--output-dir");
        startInfo.ArgumentList.Add(DataLenseLabPacks.LabRoot);
        startInfo.ArgumentList.Add("--hardware-context");
        startInfo.ArgumentList.Add(DataLenseLabPacks.LabHardwareContextHex);
        foreach ((string name, string value) in extraArgs)
        {
            startInfo.ArgumentList.Add(name);
            startInfo.ArgumentList.Add(value);
        }

        var sw = Stopwatch.StartNew();
        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start microLLEM index builder.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        sw.Stop();

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                "microLLEM index build failed with exit code "
                + process.ExitCode.ToString(CultureInfo.InvariantCulture)
                + ". "
                + stderr);
        }

        return new MicroLlemBuildResult(
            intent,
            Built: true,
            AlreadyExisted: false,
            sw.ElapsedMilliseconds,
            stdout);
    }

    private static string NormalizeCustomerId(string customerId)
    {
        string trimmed = customerId.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 12 || trimmed.Any(ch => !char.IsDigit(ch)))
            throw new InvalidOperationException("Invalid customer_id for customer context.");
        return trimmed.PadLeft(8, '0');
    }

    public static string NormalizeSearchQuery(string value)
    {
        string normalized = string.Join(' ', value.Trim().ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (normalized.Length < 2 || normalized.Length > 80)
            throw new InvalidOperationException("Invalid customer name search.");
        if (!Regex.IsMatch(normalized, @"^[\wÀ-ÿ .'\-]+$"))
            throw new InvalidOperationException("Invalid customer name search.");
        return normalized;
    }

    public static string NormalizeCity(string value)
    {
        string normalized = string.Join(' ', value.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (normalized.Length < 2 || normalized.Length > 80)
            throw new InvalidOperationException("Invalid city.");
        return normalized;
    }

    private static string NormalizeGender(string value)
    {
        string normalized = value.Trim().ToUpperInvariant();
        if (normalized is not ("M" or "V"))
            throw new InvalidOperationException("Invalid gender.");
        return normalized;
    }

    private static string NormalizePeriod(string value)
    {
        string normalized = value.Trim();
        if (!Regex.IsMatch(normalized, @"^20\d{2}-(0[1-9]|1[0-2])$"))
            throw new InvalidOperationException("Invalid period.");
        return normalized;
    }
}
