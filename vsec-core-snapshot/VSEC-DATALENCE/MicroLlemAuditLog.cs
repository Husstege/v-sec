using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Vsec.Apps.DataLense;

internal static class MicroLlemAuditLog
{
    public static void AppendIncompleteQuestion(string role, string question)
    {
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(question))).ToLowerInvariant();
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"incomplete_question","role":"{{Escape(role)}}","question_sha256":"{{hash}}","question_length":{{question.Length}},"decision":"REFUSED","chunks":0,"bytes":0}""");

        AppendLine("microllem_audit", line);
    }

    public static void AppendCustomerOpen(string role, string customerId)
    {
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"customer_context_open","role":"{{Escape(role)}}","customer_id":"{{Escape(customerId)}}","decision":"ALLOWED","scope":"single_customer","ttl_minutes":30}""");

        AppendLine("customer_context_audit", line);
    }

    public static void AppendCustomerAction(string role, string customerId, string action, string decision)
    {
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"customer_action","role":"{{Escape(role)}}","customer_id":"{{Escape(customerId)}}","action":"{{Escape(action)}}","decision":"{{Escape(decision)}}","scope":"single_customer"}""");

        AppendLine("customer_action_audit", line);
    }

    public static void AppendCustomerClose(string role, string customerId)
    {
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"customer_context_close","role":"{{Escape(role)}}","customer_id":"{{Escape(customerId)}}","decision":"ALLOWED","scope":"single_customer","runtime":"zeroized"}""");

        AppendLine("customer_context_audit", line);
    }

    public static void AppendDemoEvent(string role, string eventName, string detail, string decision = "ALLOWED")
    {
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"{{Escape(eventName)}}","role":"{{Escape(role)}}","detail":"{{Escape(detail)}}","decision":"{{Escape(decision)}}"}""");

        AppendLine("demo_audit_stream", line);
    }

    public static void AppendInvoiceDetailMaterialized(string role, string customerId, string invoiceRef, string sourcePackDir, string targetPackDir, int rows)
    {
        string sourceHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sourcePackDir))).ToLowerInvariant();
        string targetHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(targetPackDir))).ToLowerInvariant();
        string line = string.Create(
            CultureInfo.InvariantCulture,
            $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","event":"invoice_detail_materialized","role":"{{Escape(role)}}","customer_id":"{{Escape(customerId)}}","invoice_ref":"{{Escape(invoiceRef)}}","decision":"MATERIALIZED+ALLOWED","source_pack_sha256":"{{sourceHash}}","target_pack_sha256":"{{targetHash}}","rows":{{rows}},"scope":"single_invoice"}""");

        AppendLine("microllem_audit", line);
    }

    private static void AppendLine(string storeName, string line)
    {
        VsecMutableTextStore.AppendLine(storeName, line);
    }

    private static string Escape(string value)
    {
        return value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal);
    }
}
