using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Vsec.Apps.DataLense;

internal sealed record CustomerMutation(
    DateTimeOffset Timestamp,
    string CustomerId,
    string Action,
    string Category,
    string Details,
    string DueDate,
    string User);

internal sealed record CustomerActionState(
    bool DpoHoldActive,
    bool CancellationPending,
    bool SubscriptionCancelled,
    bool SubscriptionChangePending,
    bool DeviceExchangePending,
    bool ComplaintEscalated,
    bool InvoiceDisputePending,
    bool CallbackScheduled,
    bool LimitedOfferPending)
{
    public bool HasOperationalRestriction =>
        DpoHoldActive
        || CancellationPending
        || SubscriptionCancelled
        || SubscriptionChangePending
        || DeviceExchangePending
        || ComplaintEscalated
        || InvoiceDisputePending
        || CallbackScheduled
        || LimitedOfferPending;
}

internal sealed record CustomerWorkflowSummary(
    string CustomerId,
    string Domain,
    string Status,
    DateTimeOffset Timestamp,
    string Details);

internal static class CustomerMutableStore
{
    private const string StoreName = "customer_mutable_layer";

    public static bool HasWorkflowStore() => VsecMutableTextStore.Exists(StoreName);

    public static CustomerMutation Append(
        string customerId,
        string action,
        string category,
        string details,
        string dueDate,
        string user)
    {
        var mutation = new CustomerMutation(
            DateTimeOffset.UtcNow,
            customerId,
            action,
            category,
            details,
            dueDate,
            user);

        string line = JsonSerializer.Serialize(mutation);
        VsecMutableTextStore.AppendLine(StoreName, line);
        return mutation;
    }

    public static IReadOnlyList<CustomerMutation> RecentForCustomer(string customerId, int take = 10)
    {
        if (!HasWorkflowStore())
            return [];

        var rows = new List<CustomerMutation>();
        foreach (string line in VsecMutableTextStore.ReadLines(StoreName))
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            try
            {
                CustomerMutation? mutation = JsonSerializer.Deserialize<CustomerMutation>(line);
                if (mutation is not null && string.Equals(mutation.CustomerId, customerId, StringComparison.Ordinal))
                    rows.Add(mutation);
            }
            catch (JsonException)
            {
                // Ignore partial lab writes; append-only audit remains authoritative.
            }
        }

        return rows
            .OrderByDescending(row => row.Timestamp)
            .Take(take)
            .ToList();
    }

    public static CustomerActionState GetState(string customerId)
    {
        IReadOnlyList<CustomerMutation> rows = RecentForCustomer(customerId, 200)
            .OrderBy(row => row.Timestamp)
            .ToList();

        bool dpoHold = false;
        bool cancellation = false;
        bool cancelled = false;
        bool subscriptionChange = false;
        bool deviceExchange = false;
        bool complaint = false;
        bool invoiceDispute = false;
        bool callback = false;
        bool offer = false;

        foreach (CustomerMutation row in rows)
        {
            switch (ActionKey(row))
            {
                case "dpo_hold":
                    dpoHold = true;
                    break;
                case "dpo_hold_released":
                    dpoHold = false;
                    break;
                case "cancel_subscription":
                    cancellation = true;
                    cancelled = false;
                    break;
                case "cancel_subscription_completed":
                    cancellation = false;
                    cancelled = true;
                    break;
                case "cancel_subscription_cancelled":
                    cancellation = false;
                    break;
                case "change_subscription":
                    subscriptionChange = true;
                    break;
                case "change_subscription_completed":
                case "change_subscription_cancelled":
                    subscriptionChange = false;
                    break;
                case "device_exchange":
                    deviceExchange = true;
                    break;
                case "device_exchange_completed":
                case "device_exchange_cancelled":
                    deviceExchange = false;
                    break;
                case "escalate_complaint":
                    complaint = true;
                    break;
                case "escalate_complaint_completed":
                case "escalate_complaint_cancelled":
                    complaint = false;
                    break;
                case "invoice_dispute":
                    invoiceDispute = true;
                    break;
                case "invoice_dispute_completed":
                case "invoice_dispute_cancelled":
                    invoiceDispute = false;
                    break;
                case "schedule_callback":
                    callback = true;
                    break;
                case "schedule_callback_completed":
                case "schedule_callback_cancelled":
                    callback = false;
                    break;
                case "limited_offer":
                    offer = true;
                    break;
                case "limited_offer_completed":
                case "limited_offer_cancelled":
                    offer = false;
                    break;
            }
        }

        return new CustomerActionState(
            DpoHoldActive: dpoHold,
            CancellationPending: cancellation,
            SubscriptionCancelled: cancelled,
            SubscriptionChangePending: subscriptionChange,
            DeviceExchangePending: deviceExchange,
            ComplaintEscalated: complaint,
            InvoiceDisputePending: invoiceDispute,
            CallbackScheduled: callback,
            LimitedOfferPending: offer);
    }

    public static IReadOnlyList<CustomerMutation> ActiveMutations(string customerId)
    {
        IReadOnlyList<CustomerMutation> rows = RecentForCustomer(customerId, 200)
            .OrderBy(row => row.Timestamp)
            .ToList();

        var active = new Dictionary<string, CustomerMutation>(StringComparer.OrdinalIgnoreCase);
        foreach (CustomerMutation row in rows)
        {
            string key = ActionKey(row);
            switch (key)
            {
                case "dpo_hold":
                case "cancel_subscription":
                case "change_subscription":
                case "device_exchange":
                case "escalate_complaint":
                case "invoice_dispute":
                case "schedule_callback":
                case "limited_offer":
                    active[key] = row;
                    break;
                case "dpo_hold_released":
                    active.Remove("dpo_hold");
                    break;
                case "cancel_subscription_completed":
                case "cancel_subscription_cancelled":
                    active.Remove("cancel_subscription");
                    break;
                case "change_subscription_completed":
                case "change_subscription_cancelled":
                    active.Remove("change_subscription");
                    break;
                case "device_exchange_completed":
                case "device_exchange_cancelled":
                    active.Remove("device_exchange");
                    break;
                case "escalate_complaint_completed":
                case "escalate_complaint_cancelled":
                    active.Remove("escalate_complaint");
                    break;
                case "invoice_dispute_completed":
                case "invoice_dispute_cancelled":
                    active.Remove("invoice_dispute");
                    break;
                case "schedule_callback_completed":
                case "schedule_callback_cancelled":
                    active.Remove("schedule_callback");
                    break;
                case "limited_offer_completed":
                case "limited_offer_cancelled":
                    active.Remove("limited_offer");
                    break;
            }
        }

        return active.Values
            .OrderBy(row => row.Timestamp)
            .ToList();
    }

    public static string? PrimaryPendingAction(string customerId)
    {
        CustomerActionState state = GetState(customerId);
        if (state.DpoHoldActive)
            return "dpo_hold";
        if (state.CancellationPending)
            return "cancel_subscription";
        if (state.SubscriptionChangePending)
            return "change_subscription";
        if (state.DeviceExchangePending)
            return "device_exchange";
        if (state.ComplaintEscalated)
            return "escalate_complaint";
        if (state.InvoiceDisputePending)
            return "invoice_dispute";
        if (state.CallbackScheduled)
            return "schedule_callback";
        if (state.LimitedOfferPending)
            return "limited_offer";
        return null;
    }

    public static IReadOnlyList<CustomerWorkflowSummary> CancellationSummaries(int take = 20)
    {
        return WorkflowSummaries("cancellation", "all", take);
    }

    public static IReadOnlyList<CustomerWorkflowSummary> WorkflowSummaries(
        string domain,
        string status,
        int take = 25)
    {
        if (!VsecMutableTextStore.Exists(StoreName))
            return [];

        string normalizedDomain = NormalizeWorkflowDomain(domain);
        string normalizedStatus = NormalizeWorkflowStatus(status);
        bool latestPerCustomerDomain = normalizedStatus is "pending" or "all";
        var latest = new Dictionary<string, CustomerMutation>(StringComparer.OrdinalIgnoreCase);
        var directRows = new List<CustomerMutation>();

        foreach (CustomerMutation mutation in ReadAll())
        {
            string key = ActionKey(mutation);
            string mutationDomain = WorkflowDomainForActionKey(key);
            if (mutationDomain.Length == 0)
                continue;
            if (normalizedDomain != "all" && !string.Equals(mutationDomain, normalizedDomain, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!WorkflowStatusMatches(key, mutation.DueDate, normalizedStatus))
                continue;

            if (latestPerCustomerDomain)
            {
                latest[mutation.CustomerId + "|" + mutationDomain] = mutation;
            }
            else
            {
                directRows.Add(mutation);
            }
        }

        IEnumerable<CustomerMutation> source = latestPerCustomerDomain
            ? latest.Values.Where(row => normalizedStatus != "pending" || IsPendingAction(ActionKey(row)))
            : directRows;

        return source
            .Select(row => new CustomerWorkflowSummary(
                row.CustomerId,
                WorkflowDomainLabel(WorkflowDomainForActionKey(ActionKey(row))),
                WorkflowStatusLabel(ActionKey(row), row.DueDate),
                row.Timestamp,
                row.Details))
            .OrderByDescending(row => row.Timestamp)
            .Take(take)
            .ToList();
    }

    public static bool CanStartAction(
        string customerId,
        string action,
        string role,
        out string reason)
    {
        CustomerActionState state = GetState(customerId);
        string? primaryPendingAction = PrimaryPendingAction(customerId);

        if (state.DpoHoldActive && role == "Klantenservice")
        {
            reason = "Klant heeft een actieve DPO-hold; klantenservice-mutaties zijn geblokkeerd.";
            return false;
        }

        if (action is "complete_action" or "cancel_pending_action")
        {
            if (primaryPendingAction is null)
            {
                reason = "Er staat geen open klantmutatie klaar om af te handelen.";
                return false;
            }

            reason = string.Empty;
            return true;
        }

        if (state.SubscriptionCancelled)
        {
            if (action is "change_subscription" or "limited_offer" or "device_exchange" or "cancel_subscription")
            {
                reason = "Het abonnement is al opgezegd; contract-, toestel- en sales-mutaties zijn geblokkeerd.";
                return false;
            }
        }

        if (state.CancellationPending)
        {
            if (action is "change_subscription" or "limited_offer" or "device_exchange" or "cancel_subscription")
            {
                reason = action == "cancel_subscription"
                    ? "Er staat al een opzegging open voor deze klant."
                    : "Er staat een opzegging open; contract-, toestel- en sales-mutaties zijn geblokkeerd.";
                return false;
            }
        }

        if (state.SubscriptionChangePending && action is "change_subscription" or "cancel_subscription")
        {
            reason = "Er staat al een abonnementswijziging open; een tweede contractmutatie vereist eerst afhandeling.";
            return false;
        }

        if (state.DeviceExchangePending && action == "device_exchange")
        {
            reason = "Er staat al een toestel-omruil open voor deze klant.";
            return false;
        }

        if (state.InvoiceDisputePending && action == "invoice_dispute")
        {
            reason = "Er staat al een factuurbetwisting open voor deze klant.";
            return false;
        }

        if (state.CallbackScheduled && action == "schedule_callback")
        {
            reason = "Er staat al een terugbelafspraak open; plan eerst de bestaande afspraak om of sluit deze af.";
            return false;
        }

        if (state.LimitedOfferPending && action == "limited_offer")
        {
            reason = "Er staat al een limited-offer claim open voor deze klant.";
            return false;
        }

        reason = string.Empty;
        return true;
    }

    public static string FormatHistoryLine(CustomerMutation mutation)
    {
        string localTime = mutation.Timestamp.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        string category = string.IsNullOrWhiteSpace(mutation.Category) ? "-" : mutation.Category;
        string detail = string.IsNullOrWhiteSpace(mutation.Details) ? "-" : mutation.Details;
        return $"{localTime}  {mutation.Action}  [{category}]  {detail}";
    }

    private static IEnumerable<CustomerMutation> ReadAll()
    {
        foreach (string line in VsecMutableTextStore.ReadLines(StoreName))
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            CustomerMutation? mutation = null;
            try
            {
                mutation = JsonSerializer.Deserialize<CustomerMutation>(line);
            }
            catch (JsonException)
            {
                // Ignore partial lab writes; append-only audit remains authoritative.
            }

            if (mutation is not null)
                yield return mutation;
        }
    }

    private static bool IsAction(CustomerMutation mutation, string action)
    {
        return string.Equals(mutation.Action, action, StringComparison.OrdinalIgnoreCase);
    }

    private static string ActionKey(string action)
    {
        return action switch
        {
            "Contactnotitie" => "contact_note",
            "DPO-hold" => "dpo_hold",
            "DPO-hold opgeheven" => "dpo_hold_released",
            "Abonnement opzeggen" => "cancel_subscription",
            "Opzegging voltooid" => "cancel_subscription_completed",
            "Opzegging geannuleerd" => "cancel_subscription_cancelled",
            "Abonnement wijzigen" => "change_subscription",
            "Abonnementswijziging voltooid" => "change_subscription_completed",
            "Abonnementswijziging geannuleerd" => "change_subscription_cancelled",
            "Toestel-omruil" => "device_exchange",
            "Toestel-omruil voltooid" => "device_exchange_completed",
            "Toestel-omruil geannuleerd" => "device_exchange_cancelled",
            "Klacht escaleren" => "escalate_complaint",
            "Klacht opgelost" => "escalate_complaint_completed",
            "Escalatie geannuleerd" => "escalate_complaint_cancelled",
            "Factuur betwisten" => "invoice_dispute",
            "Factuurbetwisting opgelost" => "invoice_dispute_completed",
            "Factuurbetwisting geannuleerd" => "invoice_dispute_cancelled",
            "Terugbel-afspraak" => "schedule_callback",
            "Terugbel-afspraak voltooid" => "schedule_callback_completed",
            "Terugbel-afspraak geannuleerd" => "schedule_callback_cancelled",
            "Limited offer" => "limited_offer",
            "Limited offer voltooid" => "limited_offer_completed",
            "Limited offer geannuleerd" => "limited_offer_cancelled",
            _ => action
        };
    }

    private static string ActionKey(CustomerMutation mutation)
    {
        string key = ActionKey(mutation.Action);
        if (string.Equals(key, "contact_note", StringComparison.OrdinalIgnoreCase)
            && IsComplaintCategory(mutation.Category))
            return "escalate_complaint";

        return key;
    }

    private static bool IsComplaintCategory(string category)
    {
        return category.Contains("klacht", StringComparison.OrdinalIgnoreCase)
            || category.Contains("complaint", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeWorkflowDomain(string domain)
    {
        return domain switch
        {
            "cancellations" => "cancellation",
            "callbacks" => "callback",
            "complaints" => "complaint",
            "dpo_holds" => "dpo_hold",
            "offers" => "limited_offer",
            "device_exchanges" => "device_exchange",
            _ => string.IsNullOrWhiteSpace(domain) ? "all" : domain
        };
    }

    private static string NormalizeWorkflowStatus(string status)
    {
        return status switch
        {
            "open" => "pending",
            "active" => "pending",
            "afgerond" => "completed",
            "voltooid" => "completed",
            "closed" => "completed",
            "geannuleerd" => "cancelled",
            "vandaag" => "due_today",
            _ => string.IsNullOrWhiteSpace(status) ? "pending" : status
        };
    }

    private static string WorkflowDomainForActionKey(string key)
    {
        return key switch
        {
            "cancel_subscription" or "cancel_subscription_completed" or "cancel_subscription_cancelled" => "cancellation",
            "change_subscription" or "change_subscription_completed" or "change_subscription_cancelled" => "subscription_change",
            "device_exchange" or "device_exchange_completed" or "device_exchange_cancelled" => "device_exchange",
            "escalate_complaint" or "escalate_complaint_completed" or "escalate_complaint_cancelled" => "complaint",
            "invoice_dispute" or "invoice_dispute_completed" or "invoice_dispute_cancelled" => "complaint",
            "schedule_callback" or "schedule_callback_completed" or "schedule_callback_cancelled" => "callback",
            "limited_offer" or "limited_offer_completed" or "limited_offer_cancelled" => "limited_offer",
            "dpo_hold" or "dpo_hold_released" => "dpo_hold",
            _ => string.Empty
        };
    }

    private static bool WorkflowStatusMatches(string key, string dueDate, string status)
    {
        return status switch
        {
            "all" => true,
            "pending" => IsPendingAction(key) || IsCompletedAction(key) || IsCancelledAction(key),
            "completed" => IsCompletedAction(key),
            "cancelled" => IsCancelledAction(key),
            "due_today" => IsPendingAction(key) && IsDueToday(dueDate),
            _ => IsPendingAction(key)
        };
    }

    private static bool IsPendingAction(string key)
    {
        return key is "dpo_hold"
            or "cancel_subscription"
            or "change_subscription"
            or "device_exchange"
            or "escalate_complaint"
            or "invoice_dispute"
            or "schedule_callback"
            or "limited_offer";
    }

    private static bool IsCompletedAction(string key)
    {
        return key is "dpo_hold_released"
            or "cancel_subscription_completed"
            or "change_subscription_completed"
            or "device_exchange_completed"
            or "escalate_complaint_completed"
            or "invoice_dispute_completed"
            or "schedule_callback_completed"
            or "limited_offer_completed";
    }

    private static bool IsCancelledAction(string key)
    {
        return key.EndsWith("_cancelled", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDueToday(string dueDate)
    {
        if (string.IsNullOrWhiteSpace(dueDate))
            return false;

        string token = dueDate.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        return DateTime.TryParseExact(
                token,
                "dd-MM-yyyy",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal,
                out DateTime date)
            && date.Date == DateTime.Today;
    }

    private static string WorkflowDomainLabel(string domain)
    {
        return domain switch
        {
            "cancellation" => "Opzegging",
            "subscription_change" => "Abonnementswijziging",
            "device_exchange" => "Toestel-omruil",
            "complaint" => "Klacht",
            "callback" => "Terugbel-afspraak",
            "limited_offer" => "Limited offer",
            "dpo_hold" => "DPO-hold",
            _ => domain
        };
    }

    private static string WorkflowStatusLabel(string key, string dueDate)
    {
        string suffix = string.IsNullOrWhiteSpace(dueDate) ? string.Empty : " | planning " + dueDate;
        return key switch
        {
            "cancel_subscription" => "Opzegging open" + suffix,
            "cancel_subscription_completed" => "Opgezegd",
            "cancel_subscription_cancelled" => "Opzegging geannuleerd",
            "change_subscription" => "Wijziging open" + suffix,
            "change_subscription_completed" => "Wijziging voltooid",
            "change_subscription_cancelled" => "Wijziging geannuleerd",
            "device_exchange" => "Omruil open" + suffix,
            "device_exchange_completed" => "Omruil voltooid",
            "device_exchange_cancelled" => "Omruil geannuleerd",
            "escalate_complaint" => "Klacht open" + suffix,
            "escalate_complaint_completed" => "Klacht opgelost",
            "escalate_complaint_cancelled" => "Escalatie geannuleerd",
            "schedule_callback" => "Callback open" + suffix,
            "schedule_callback_completed" => "Callback voltooid",
            "schedule_callback_cancelled" => "Callback geannuleerd",
            "limited_offer" => "Offer pending" + suffix,
            "limited_offer_completed" => "Offer voltooid",
            "limited_offer_cancelled" => "Offer geannuleerd",
            "dpo_hold" => "DPO-hold actief" + suffix,
            "dpo_hold_released" => "DPO-hold opgeheven",
            _ => key
        };
    }
}
