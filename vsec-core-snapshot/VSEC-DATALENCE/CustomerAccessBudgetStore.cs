using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Vsec.Apps.DataLense;

internal sealed record CustomerAccessBudgetSnapshot(
    int TodayOpened,
    int SoftLimit,
    int HardLimit,
    int RecentOpened,
    int RecentLimit);

internal sealed record CustomerAccessBudgetDecision(
    bool Allowed,
    bool SoftWarning,
    string Message,
    CustomerAccessBudgetSnapshot Snapshot);

internal static class CustomerAccessBudgetStore
{
    private const int SoftLimit = 80;
    private const int HardLimit = 150;
    private const int RecentLimit = 10;
    private static readonly TimeSpan RecentWindow = TimeSpan.FromMinutes(5);
    private const string StoreName = "customer_access_budget";

    public static CustomerAccessBudgetSnapshot Snapshot(string user)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset lastReset = DateTimeOffset.MinValue;
        foreach ((DateTimeOffset timestamp, string rowUser, string eventName) in ReadRows())
        {
            if (string.Equals(rowUser, user, StringComparison.OrdinalIgnoreCase)
                && string.Equals(eventName, "customer_access_budget_reset", StringComparison.OrdinalIgnoreCase)
                && timestamp > lastReset)
            {
                lastReset = timestamp;
            }
        }

        int today = 0;
        int recent = 0;
        foreach ((DateTimeOffset timestamp, string rowUser, string eventName) in ReadRows())
        {
            if (!string.Equals(rowUser, user, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.Equals(eventName, "customer_access_budget_open", StringComparison.OrdinalIgnoreCase))
                continue;
            if (timestamp <= lastReset)
                continue;
            if (timestamp.ToLocalTime().Date == now.ToLocalTime().Date)
                today++;
            if (now - timestamp <= RecentWindow)
                recent++;
        }

        return new CustomerAccessBudgetSnapshot(today, SoftLimit, HardLimit, recent, RecentLimit);
    }

    public static CustomerAccessBudgetDecision CanOpen(string user)
    {
        CustomerAccessBudgetSnapshot snapshot = Snapshot(user);
        if (snapshot.TodayOpened >= snapshot.HardLimit)
        {
            return new CustomerAccessBudgetDecision(
                false,
                false,
                $"Daglimiet bereikt: {snapshot.TodayOpened}/{snapshot.HardLimit} klantopeningen. Supervisor-override vereist.",
                snapshot);
        }

        if (snapshot.RecentOpened >= snapshot.RecentLimit)
        {
            return new CustomerAccessBudgetDecision(
                false,
                false,
                $"Tempo-limiet bereikt: {snapshot.RecentOpened}/{snapshot.RecentLimit} klantopeningen in 5 minuten. Wacht of vraag supervisor-override.",
                snapshot);
        }

        bool soft = snapshot.TodayOpened + 1 >= snapshot.SoftLimit;
        string message = soft
            ? $"Hoog volume: na deze opening staat de teller op {snapshot.TodayOpened + 1}/{snapshot.SoftLimit}. Zoek- en kijkacties worden opgeslagen voor privacy-audit."
            : $"Klantopening toegestaan: {snapshot.TodayOpened + 1}/{snapshot.SoftLimit}. Zoek- en kijkacties worden opgeslagen voor privacy-audit.";
        return new CustomerAccessBudgetDecision(true, soft, message, snapshot);
    }

    public static CustomerAccessBudgetSnapshot AppendOpen(string user, string role, string customerId)
    {
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"customer_access_budget_open","user":"{{Escape(user)}}","role":"{{Escape(role)}}","customer_id":"{{Escape(customerId)}}"}""");
        VsecMutableTextStore.AppendLine(StoreName, line);

        return Snapshot(user);
    }

    public static CustomerAccessBudgetSnapshot AppendDemoReset(string user)
    {
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"customer_access_budget_reset","user":"{{Escape(user)}}"}""");
        VsecMutableTextStore.AppendLine(StoreName, line);
        return Snapshot(user);
    }

    private static IEnumerable<(DateTimeOffset Timestamp, string User, string EventName)> ReadRows()
    {
        if (!VsecMutableTextStore.Exists(StoreName))
            yield break;

        foreach (string line in VsecMutableTextStore.ReadLines(StoreName))
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            using JsonDocument? doc = TryParse(line);
            if (doc is null)
                continue;

            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("ts", out JsonElement tsElement)
                || !root.TryGetProperty("user", out JsonElement userElement))
            {
                continue;
            }

            string eventName = root.TryGetProperty("event", out JsonElement eventElement)
                ? eventElement.GetString() ?? "customer_access_budget_open"
                : "customer_access_budget_open";
            if (DateTimeOffset.TryParse(tsElement.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset timestamp))
                yield return (timestamp, userElement.GetString() ?? string.Empty, eventName);
        }
    }

    private static JsonDocument? TryParse(string line)
    {
        try
        {
            return JsonDocument.Parse(line);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Escape(string value)
    {
        return value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal);
    }
}
