using System.Diagnostics;

namespace Vsec.Apps.DataLense;

public sealed record DataLenseHeadlessResult(
    bool Allowed,
    string Role,
    string Question,
    string Intent,
    string Decision,
    string Answer,
    int ChunksActivated,
    long BlobBytesActivated,
    long PayloadBytes,
    long ElapsedMicroseconds,
    long EndToEndMicroseconds,
    string ReaderStatus);

public sealed record DataLenseHeadlessBatchResult(
    bool Allowed,
    string Role,
    int QueryCount,
    long InitMicroseconds,
    long BatchWallMicroseconds,
    long SumQueryMicroseconds,
    long FirstQueryMicroseconds,
    long WarmQueryAverageMicroseconds,
    long BlobBytesActivated,
    IReadOnlyList<DataLenseHeadlessResult> Results);

public sealed record DataLenseCityCount(string City, long Count);
public sealed record DataLenseAgeGenderCount(string City, string Gender, int Age, long Customers);

public static class DataLenseHeadlessQuery
{
    public static DataLenseHeadlessResult Run(string role, string question, string language = "nl")
    {
        var router = new DataLenseIntentRouter();
        DataLenseLanguage selectedLanguage = string.Equals(language, "en", StringComparison.OrdinalIgnoreCase)
            ? DataLenseLanguage.English
            : DataLenseLanguage.Dutch;

        return RunWithRouter(router, role, question, selectedLanguage);
    }

    public static DataLenseHeadlessBatchResult RunBatch(string role, IReadOnlyList<string> questions, string language = "nl")
    {
        DataLenseLanguage selectedLanguage = string.Equals(language, "en", StringComparison.OrdinalIgnoreCase)
            ? DataLenseLanguage.English
            : DataLenseLanguage.Dutch;

        Stopwatch initWatch = Stopwatch.StartNew();
        var router = new DataLenseIntentRouter();
        initWatch.Stop();

        var results = new List<DataLenseHeadlessResult>();
        Stopwatch batchWatch = Stopwatch.StartNew();
        foreach (string question in questions.Where(q => !string.IsNullOrWhiteSpace(q)))
            results.Add(RunWithRouter(router, role, question, selectedLanguage));
        batchWatch.Stop();

        long first = results.Count == 0 ? 0 : results[0].EndToEndMicroseconds;
        long warmAverage = results.Count <= 1
            ? 0
            : Math.Max(1, (long)results.Skip(1).Average(r => r.EndToEndMicroseconds));

        return new DataLenseHeadlessBatchResult(
            results.Count > 0 && results.All(r => r.Allowed),
            role,
            results.Count,
            Math.Max(1, (long)(initWatch.Elapsed.TotalMilliseconds * 1000.0)),
            Math.Max(1, (long)(batchWatch.Elapsed.TotalMilliseconds * 1000.0)),
            results.Sum(r => r.EndToEndMicroseconds),
            first,
            warmAverage,
            results.Sum(r => r.BlobBytesActivated),
            results);
    }

    public static IReadOnlyList<DataLenseCityCount> ExportCityCounts()
    {
        var reader = new VsecIndexPackReader();
        VsecIndexTableLookup lookup = reader.ReadCsvRows(
            DataLenseLabPacks.CustomersByCity256Kb,
            int.MaxValue,
            DataLenseLabPacks.LabHardwareContextHex);

        return lookup.Rows
            .Select(row =>
            {
                row.TryGetValue("city", out string? city);
                row.TryGetValue("count", out string? countText);
                long.TryParse(countText, out long count);
                return new DataLenseCityCount(city?.Trim() ?? string.Empty, count);
            })
            .Where(row => row.City.Length > 0)
            .OrderByDescending(row => row.Count)
            .ThenBy(row => row.City, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<DataLenseAgeGenderCount> ExportAgeGenderCounts()
    {
        var reader = new VsecIndexPackReader();
        VsecIndexTableLookup lookup = reader.ReadCsvRows(
            DataLenseLabPacks.CustomersCityAgeGenderCube16Mb,
            int.MaxValue,
            DataLenseLabPacks.LabHardwareContextHex);

        return lookup.Rows
            .Select(row =>
            {
                row.TryGetValue("city", out string? city);
                row.TryGetValue("gender", out string? gender);
                row.TryGetValue("age", out string? ageText);
                row.TryGetValue("customers", out string? customersText);
                int.TryParse(ageText, out int age);
                long.TryParse(customersText, out long customers);
                return new DataLenseAgeGenderCount(city?.Trim() ?? string.Empty, gender?.Trim() ?? string.Empty, age, customers);
            })
            .Where(row => row.City.Length > 0 && row.Gender.Length > 0 && row.Age > 0)
            .OrderBy(row => row.City, StringComparer.OrdinalIgnoreCase)
            .ThenBy(row => row.Gender, StringComparer.OrdinalIgnoreCase)
            .ThenBy(row => row.Age)
            .ToList();
    }

    private static DataLenseHeadlessResult RunWithRouter(DataLenseIntentRouter router, string role, string question, DataLenseLanguage selectedLanguage)
    {
        Stopwatch watch = Stopwatch.StartNew();
        DataLenseQueryResult result = router.Route(role, question, selectedLanguage);
        watch.Stop();

        return new DataLenseHeadlessResult(
            result.Allowed,
            result.Role,
            result.Question,
            result.Intent,
            result.Decision,
            result.Answer,
            result.ChunksActivated,
            result.BlobBytesActivated,
            result.PayloadBytes,
            result.ElapsedMicroseconds,
            Math.Max(1, (long)(watch.Elapsed.TotalMilliseconds * 1000.0)),
            result.ReaderStatus);
    }
}
