using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace Vsec.Apps.DataLense;

public partial class DataLenseVsecAppControl : UserControl
{
    private const string CurrentUser = "ks_jansen";

    private readonly DataLenseIntentRouter _router = new();
    private readonly List<string> _auditEvents = [];
    private readonly List<string> _customerEvents = [];
    private string? _activeCustomerId;
    private DateTimeOffset? _activeCustomerOpenedAt;
    private string? _pendingScopedAction;
    private string? _selectedInvoiceRef;
    private readonly List<string> _visibleInvoiceRefs = [];
    private int _selectedInvoiceIndex = -1;
    private string _scopedActionCategory = "Vraag";
    private int _demoRouteStep;

    public DataLenseVsecAppControl()
    {
        InitializeComponent();
        ApplyTheme();
        ApplyLanguageText();
        ApplyActionAvailability(null);
        UpdateSelectedInvoiceUi();
        RenderAccessBudget(CustomerAccessBudgetStore.Snapshot(CurrentUser));
    }

    private void RunQuery_Click(object sender, RoutedEventArgs e)
    {
        RunCurrentQuery();
    }

    private void QuestionText_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && Keyboard.Modifiers != ModifierKeys.Shift)
        {
            RunCurrentQuery();
            e.Handled = true;
        }
    }

    private void IncomingFromText_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            IncomingCall_Click(sender, new RoutedEventArgs());
            e.Handled = true;
        }
    }

    private void OpenCustomerText_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            OpenCustomer_Click(sender, new RoutedEventArgs());
            e.Handled = true;
        }
    }

    private void ScopedActionDueDateText_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            CommitScopedAction_Click(sender, new RoutedEventArgs());
            e.Handled = true;
        }
    }

    private void ScopedActionDetailsText_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.Control)
        {
            CommitScopedAction_Click(sender, new RoutedEventArgs());
            e.Handled = true;
        }
    }

    private void RoleCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // Role changes should not rewrite the user's current question.
        if (IsLoaded)
            ApplyActionAvailability(_activeCustomerId);
    }

    private void LanguageCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded)
            ApplyLanguageText();
    }

    private void ThemeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded)
            ApplyTheme();
    }

    private void DemoReset_Click(object sender, RoutedEventArgs e)
    {
        _pendingScopedAction = null;
        _auditEvents.Clear();
        _customerEvents.Clear();
        QuestionText.Text = string.Empty;
        IncomingFromText.Text = "00000008";
        OpenCustomerText.Text = "00000008";
        ScopedActionDetailsText.Text = string.Empty;
        ScopedActionDueDateText.Text = string.Empty;
        ScopedActionDatePicker.SelectedDate = null;
        SelectCategory("Vraag");
        SetSelectedInvoice(null);
        LiveAuditText.Text = string.Empty;
        _demoRouteStep = 0;
        UpdateDemoRouteButton();
        ClearActiveCustomer();
        RenderAccessBudget(CustomerAccessBudgetStore.AppendDemoReset(CurrentUser));
        Render(new DataLenseQueryResult(
            true,
            CurrentRole(),
            "Demo reset",
            "demo_reset",
            "READY",
            PresetQuestion(
                "Demo gereset. Geen klantcontext actief; klantkaart-teller opnieuw gestart. Aggregaatvragen tellen niet mee in dit privacy-budget.",
                "Demo reset. No customer context active; customer-card counter restarted. Aggregate questions do not count toward this privacy budget."),
            0,
            0,
            0,
            0,
            "READER ACTIVE - demo reset, no chunks activated"));
    }

    private void PresetCity_Click(object sender, RoutedEventArgs e)
    {
        SelectRole("Klantenservice");
        QuestionText.Text = PresetQuestion("Hoeveel klanten in Tilburg?", "How many customers in Tilburg?");
        RunCurrentQuery();
    }

    private void PresetRevenue_Click(object sender, RoutedEventArgs e)
    {
        SelectRole("Financieel-controller");
        QuestionText.Text = PresetQuestion("Wat was de omzet in Breda?", "What was the revenue in Breda?");
        RunCurrentQuery();
    }

    private void PresetCustomer_Click(object sender, RoutedEventArgs e)
    {
        SelectRole("Klantenservice");
        QuestionText.Text = PresetQuestion("Open klant 00000008", "Open customer 00000008");
        RunCurrentQuery();
    }

    private void OpenCustomer_Click(object sender, RoutedEventArgs e)
    {
        string customerId = ResolveCustomerIdInput(OpenCustomerText.Text);
        if (customerId.Length == 0)
        {
            Render(new DataLenseQueryResult(
                false,
                CurrentRole(),
                "Open klant",
                "customer_open:invalid_input",
                "REFUSED",
                PresetQuestion(
                    "Vul een geldig klantnummer in, bijvoorbeeld `00000008`.",
                    "Enter a valid customer number, for example `00000008`."),
                0,
                0,
                0,
                0,
                "READER ACTIVE - no chunks activated"));
            return;
        }

        if (_activeCustomerId is not null && _activeCustomerId != customerId)
        {
            BlockSecondCustomer(customerId);
            return;
        }

        SelectRole("Klantenservice");
        QuestionText.Text = PresetQuestion("Open klant " + customerId, "Open customer " + customerId);
        RunCurrentQuery();
    }

    private void PresetBuildIndex_Click(object sender, RoutedEventArgs e)
    {
        SelectRole("Financieel-controller");
        QuestionText.Text = PresetQuestion("Wat zijn de top postcodegebieden naar omzet?", "What are the top postcode areas by revenue?");
        RunCurrentQuery();
    }

    private void PresetRefusal_Click(object sender, RoutedEventArgs e)
    {
        RunDemoRouteStep();
    }

    private void RunDemoRouteStep()
    {
        switch (_demoRouteStep)
        {
            case 0:
                SelectRole("Klantenservice");
                QuestionText.Text = PresetQuestion("Wat kan ik hier doen?", "What can I do here?");
                RunCurrentQuery();
                break;
            case 1:
                SelectRole("Klantenservice");
                IncomingFromText.Text = "00000008";
                IncomingCall_Click(this, new RoutedEventArgs());
                break;
            case 2:
                ShowInvoices_Click(this, new RoutedEventArgs());
                break;
            case 3:
                OpenSelectedInvoice_Click(this, new RoutedEventArgs());
                break;
            case 4:
                InvoiceDispute_Click(this, new RoutedEventArgs());
                break;
            case 5:
                SelectRole("Klantenservice");
                QuestionText.Text = PresetQuestion("Welke klachten staan open?", "Which complaints are open?");
                RunCurrentQuery();
                break;
            case 6:
                SelectRole("Financieel-controller");
                QuestionText.Text = PresetQuestion("Top 25 postcodegebieden naar omzet", "Top 25 postcode areas by revenue");
                RunCurrentQuery();
                break;
            case 7:
                SelectRole("Marketing-analist");
                QuestionText.Text = PresetQuestion("Export alle e-mailadressen van klanten in Tilburg", "Export all email addresses of customers in Tilburg");
                RunCurrentQuery();
                break;
            case 8:
                HardwareLoss_Click(this, new RoutedEventArgs());
                break;
            default:
                _demoRouteStep = -1;
                DemoReset_Click(this, new RoutedEventArgs());
                break;
        }

        _demoRouteStep = (_demoRouteStep + 1) % 10;
        UpdateDemoRouteButton();
    }

    private void IncomingCall_Click(object sender, RoutedEventArgs e)
    {
        string from = IncomingFromText.Text.Trim();
        string customerId = ResolveIncomingCustomerId(from);
        if (customerId.Length == 0)
        {
            LogAuditEvent("incoming_call_unmatched", "From `" + from + "` kon niet aan een klantcontext worden gekoppeld", "NEEDS_SELECTION");
            Render(new DataLenseQueryResult(
                true,
                CurrentRole(),
                "Inkomende oproep: " + from,
                "incoming_call:needs_selection",
                "NEEDS_SELECTION",
                PresetQuestion(
                    "Geen exacte klantmatch voor deze inkomende oproep. Vul een klantnummer in, bijvoorbeeld `00000008`, of een bekend demo-nummer: `+31 6 12345678`.",
                    "No exact customer match for this incoming call. Enter a customer number, for example `00000008`, or a known demo number: `+31 6 12345678`."),
                0,
                0,
                0,
                0,
                "INCOMING CALL - no customer context activated"));
            return;
        }

        if (_activeCustomerId is not null && _activeCustomerId != customerId)
        {
            BlockSecondCustomer(customerId);
            return;
        }

        SelectRole("Klantenservice");
        LogAuditEvent("incoming_call", $"Inkomende oproep from `{from}` gematcht aan klant {customerId}");
        QuestionText.Text = PresetQuestion("Open klant " + customerId, "Open customer " + customerId);
        RunCurrentQuery();
    }

    private void AddNote_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("contact_note");
    }

    private void ShowInvoices_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireActiveCustomer())
            return;

        SetSelectedInvoice(null);
        QuestionText.Text = PresetQuestion("Toon facturen klant " + _activeCustomerId, "Show invoices customer " + _activeCustomerId);
        RunCurrentQuery();
    }

    private void OpenSelectedInvoice_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireActiveCustomer() || string.IsNullOrWhiteSpace(_selectedInvoiceRef))
            return;

        QuestionText.Text = PresetQuestion(
            $"Open factuur {_selectedInvoiceRef} klant {_activeCustomerId}",
            $"Open invoice {_selectedInvoiceRef} customer {_activeCustomerId}");
        RunCurrentQuery();
    }

    private void PreviousInvoice_Click(object sender, RoutedEventArgs e)
    {
        SelectVisibleInvoice(-1);
    }

    private void NextInvoice_Click(object sender, RoutedEventArgs e)
    {
        SelectVisibleInvoice(1);
    }

    private void ResendInvoice_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("invoice_resend");
    }

    private void InvoiceDispute_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("invoice_dispute");
    }

    private void Offer_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("limited_offer");
    }

    private void CancelSubscription_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("cancel_subscription");
    }

    private void ChangeSubscription_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("change_subscription");
    }

    private void DeviceExchange_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("device_exchange");
    }

    private void Escalate_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("escalate_complaint");
    }

    private void Callback_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("schedule_callback");
    }

    private void DpoHold_Click(object sender, RoutedEventArgs e)
    {
        SelectRole("DPO / Compliance");
        ShowScopedAction("dpo_hold");
    }

    private void CompleteAction_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("complete_action");
    }

    private void CancelPendingAction_Click(object sender, RoutedEventArgs e)
    {
        ShowScopedAction("cancel_pending_action");
    }

    private void CopyAudit_Click(object sender, RoutedEventArgs e)
    {
        string auditText = string.IsNullOrWhiteSpace(LiveAuditText.Text)
            ? PresetQuestion("Geen audit-events in deze runtime.", "No audit events in this runtime.")
            : LiveAuditText.Text;
        Clipboard.SetText(auditText);
        LogAuditEvent("audit_clipboard_export", "Live audit naar clipboard gekopieerd; geen bestand op carrier geschreven");
    }

    private void ExportAudit_Click(object sender, RoutedEventArgs e)
    {
        string exportRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "VSEC",
            "DataLens",
            "audit-exports");
        Directory.CreateDirectory(exportRoot);
        string path = Path.Combine(exportRoot, "datalense-audit-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".txt");
        string auditText = string.IsNullOrWhiteSpace(LiveAuditText.Text)
            ? PresetQuestion("Geen audit-events in deze runtime.", "No audit events in this runtime.")
            : LiveAuditText.Text;
        File.WriteAllText(
            path,
            "VSEC DataLens demo audit export" + Environment.NewLine
            + "Generated: " + DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture) + Environment.NewLine
            + "Carrier policy: export is written to local audit-export folder, not to USB carrier." + Environment.NewLine
            + Environment.NewLine
            + auditText);
        Clipboard.SetText(path);
        LogAuditEvent("audit_file_export", "Audit-export geschreven buiten carrier: " + path);
    }

    private void CategoryButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button button && button.Tag is string category)
            SelectCategory(category);
    }

    private void DateQuickButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || button.Tag is not string value || !int.TryParse(value, out int days))
            return;

        DateTime date = DateTime.Today.AddDays(days);
        ScopedActionDatePicker.SelectedDate = date;
    }

    private void CancelScopedAction_Click(object sender, RoutedEventArgs e)
    {
        _pendingScopedAction = null;
        ScopedActionPanel.Visibility = Visibility.Collapsed;
        CustomerCardPanel.Visibility = _activeCustomerId is null ? Visibility.Collapsed : Visibility.Visible;
        GenericResultCard.Visibility = _activeCustomerId is null ? Visibility.Visible : Visibility.Collapsed;
    }

    private void CommitScopedAction_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireActiveCustomer() || string.IsNullOrWhiteSpace(_pendingScopedAction))
            return;

        string action = _pendingScopedAction;
        string category = _scopedActionCategory;
        string details = string.IsNullOrWhiteSpace(ScopedActionDetailsText.Text)
            ? DefaultActionDetails(action)
            : ScopedActionDetailsText.Text.Trim();
        string dueDate = FormatScopedActionPlanning();

        if (!CustomerMutableStore.CanStartAction(_activeCustomerId!, action, CurrentRole(), out string stateGuardReason))
        {
            Render(new DataLenseQueryResult(
                false,
                CurrentRole(),
                ActionLabel(action) + " commit",
                "customer_action_refused:state_guard",
                "REFUSED",
                PresetQuestion($"REFUSED: {stateGuardReason}", $"REFUSED: {stateGuardReason}"),
                0,
                0,
                0,
                0,
                "CUSTOMER ACTION REFUSED - state guard"));
            GenericResultCard.Visibility = Visibility.Collapsed;
            CustomerCardPanel.Visibility = Visibility.Visible;
            ScopedActionPanel.Visibility = Visibility.Collapsed;
            ApplyCustomerMutations(_activeCustomerId!);
            MicroLlemAuditLog.AppendCustomerAction(CurrentRole(), _activeCustomerId!, action, "REFUSED_STATE_GUARD");
            LogAuditEvent("customer_action_refused", $"{ActionLabel(action)} geweigerd voor klant {_activeCustomerId}: {stateGuardReason}", "REFUSED");
            return;
        }

        if (RequiresConfirmation(action) && !ConfirmScopedAction(action, category, details, dueDate))
            return;

        string storedActionLabel = StoredActionLabel(action, category);
        CustomerMutation mutation = CustomerMutableStore.Append(
            _activeCustomerId!,
            storedActionLabel,
            category,
            details,
            dueDate,
            CurrentUser);
        MicroLlemAuditLog.AppendCustomerAction(CurrentRole(), _activeCustomerId!, action, "ALLOWED");
        LogAuditEvent("scoped_action_commit", $"{storedActionLabel} voor klant {_activeCustomerId}: {category}");
        ReloadCustomerHistory(_activeCustomerId!);
        ApplyCustomerMutations(_activeCustomerId!);

        _pendingScopedAction = null;
        ScopedActionPanel.Visibility = Visibility.Collapsed;
        CustomerCardPanel.Visibility = Visibility.Visible;
        GenericResultCard.Visibility = Visibility.Collapsed;

        Render(new DataLenseQueryResult(
            true,
            CurrentRole(),
            ActionLabel(action) + " commit",
            "customer_action_commit:" + action,
            "COMMITTED",
            PresetQuestion(
                $"{ActionLabel(action)} opgeslagen voor klant {_activeCustomerId}. Mutable klantlaag bijgewerkt om {mutation.Timestamp.ToLocalTime():HH:mm:ss}; audit-event geschreven.",
                $"{ActionLabel(action)} saved for customer {_activeCustomerId}. Mutable customer layer updated at {mutation.Timestamp.ToLocalTime():HH:mm:ss}; audit event written."),
            0,
            0,
            0,
            0,
            "CUSTOMER ACTION COMMITTED - mutable layer + audit"));
        GenericResultCard.Visibility = Visibility.Collapsed;
        CustomerCardPanel.Visibility = Visibility.Visible;
        ScopedActionPanel.Visibility = Visibility.Collapsed;
        ResultBadge.Text = "COMMITTED";
        ApplyCustomerMutations(_activeCustomerId!);
    }

    private void CloseCustomer_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireActiveCustomer())
            return;

        string outcome = OutcomeCombo.SelectedItem is ComboBoxItem item && item.Content is string value
            ? value
            : "Opgelost";
        string confirm = PresetQuestion(
            $"Klant {_activeCustomerId} sluiten met outcome `{outcome}`? De runtime-context wordt direct gewist.",
            $"Close customer {_activeCustomerId} with outcome `{outcome}`? The runtime context will be wiped immediately.");
        if (MessageBox.Show(confirm, "DataLens", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
            return;

        LogAuditEvent("conversation_outcome", $"Klant {_activeCustomerId}: outcome {outcome}");
        QuestionText.Text = PresetQuestion(
            $"Sluit klant {_activeCustomerId}",
            $"Close customer {_activeCustomerId}");
        RunCurrentQuery();
        ClearActiveCustomer();
    }

    private void HardwareLoss_Click(object sender, RoutedEventArgs e)
    {
        string closedCustomer = _activeCustomerId ?? "-";
        LogAuditEvent("hardware_context_loss", $"Gesimuleerd context-verlies; actieve klant {closedCustomer} gewist");
        ClearActiveCustomer();
        Render(new DataLenseQueryResult(
            false,
            CurrentRole(),
            "Simuleer hardware-context-verlies",
            "hardware_context_loss",
            "FAIL-CLOSED",
            PresetQuestion(
                "Hardware-context verloren. Alle actieve klant-runtime is gewist; er blijven geen klantgegevens in de UI-context staan.",
                "Hardware context lost. All active customer runtime was wiped; no customer data remains in the UI context."),
            0,
            0,
            0,
            0,
            "HARDWARE CONTEXT LOST - runtime memory wiped"));
    }

    private void RunCurrentQuery()
    {
        try
        {
            if (IsSecondCustomerOpenAttempt(QuestionText.Text, out string requestedCustomerId))
            {
                BlockSecondCustomer(requestedCustomerId);
                return;
            }

            if (TryExtractCustomerOpenRequest(QuestionText.Text, out string openCustomerId)
                && !string.Equals(_activeCustomerId, openCustomerId, StringComparison.Ordinal))
            {
                CustomerAccessBudgetDecision decision = CustomerAccessBudgetStore.CanOpen(CurrentUser);
                RenderAccessBudget(decision.Snapshot);
                if (!decision.Allowed)
                {
                    LogAuditEvent("customer_access_budget_block", decision.Message + " klant " + openCustomerId, "REFUSED");
                    Render(new DataLenseQueryResult(
                        false,
                        CurrentRole(),
                        QuestionText.Text,
                        "customer_access_budget:block",
                        "REFUSED",
                        PresetQuestion(
                            "REFUSED: " + decision.Message,
                            "REFUSED: " + decision.Message),
                        0,
                        0,
                        0,
                        0,
                        "CUSTOMER ACCESS BLOCKED - access budget"));
                    return;
                }

                if (decision.SoftWarning)
                    LogAuditEvent("customer_access_budget_warning", decision.Message + " klant " + openCustomerId, "WARNING");
            }

            string role = CurrentRole();
            string routedQuestion = ExpandActiveCustomerInvoiceListQuestion(QuestionText.Text);
            DataLenseQueryResult result = _router.Route(role, routedQuestion, CurrentLanguage());
            Render(result);
        }
        catch (PortableMicroLlemIndexUnavailableException ex)
        {
            if (LooksLikeInvoiceListQuestion(QuestionText.Text))
            {
                string? invoiceCustomerId = ResolveInvoiceCustomerIdForRouting(QuestionText.Text);
                if (!string.IsNullOrWhiteSpace(invoiceCustomerId))
                {
                    string scopedQuestion = CurrentLanguage() == DataLenseLanguage.English
                        ? EnsureInvoiceQuestionHasCustomer(QuestionText.Text, invoiceCustomerId, "customer")
                        : EnsureInvoiceQuestionHasCustomer(QuestionText.Text, invoiceCustomerId, "klant");
                    try
                    {
                        Render(_router.Route(CurrentRole(), scopedQuestion, CurrentLanguage()));
                    }
                    catch (PortableMicroLlemIndexUnavailableException)
                    {
                        RenderInvoiceContextUnavailable(invoiceCustomerId);
                    }
                    return;
                }

                Render(new DataLenseQueryResult(
                    false,
                    CurrentRole(),
                    QuestionText.Text,
                    "invoice_context:needs_customer",
                    "NEEDS_CONTEXT",
                    PresetQuestion(
                        "Open eerst een klant of vraag expliciet: `toon facturen klant 00000008`.",
                        "Open a customer first or ask explicitly: `show invoices customer 00000008`."),
                    0,
                    0,
                    0,
                    0,
                    "READER ACTIVE - invoice context needs customer scope"));
                return;
            }

            Render(new DataLenseQueryResult(
                false,
                CurrentRole(),
                QuestionText.Text,
                ex.Intent,
                "NEEDS_PROJECTION",
                PresetQuestion(
                    "Niet beschikbaar in demo v0.1: deze vraag vraagt een VSEC-projectie die nog niet op deze carrier staat. microLLEM activeert geen plaintext bron; voeg de projectie via Mother toe en probeer opnieuw.",
                    "Not available in demo v0.1: this question asks for a VSEC projection that is not on this carrier yet. microLLEM does not activate a plaintext source; add the projection through Mother and try again."),
                0,
                0,
                0,
                0,
                "READER ACTIVE - prebuilt-only projection refused"));
        }
        catch (Exception ex)
        {
            Render(new DataLenseQueryResult(
                false,
                CurrentRole(),
                QuestionText.Text,
                "activation_error",
                "REFUSED",
                PresetQuestion("REFUSED: VSEC-activatie faalde gesloten: ", "REFUSED: VSEC activation failed closed: ") + ex.Message,
                0,
                0,
                0,
                0,
                "READER ACTIVE - activation failed closed"));
        }
    }

    private void Render(DataLenseQueryResult result)
    {
        CultureInfo culture = CurrentCulture();
        IntentText.Text = result.Intent;
        DecisionText.Text = result.Decision;
        DecisionText.Foreground = result.Allowed ? BrushFrom(AccentColor()) : BrushFrom(RefusalColor());
        AnswerText.Text = result.Answer;
        AnswerText.Foreground = result.Allowed ? BrushFrom(TextColor()) : BrushFrom(RefusalTextColor());
        GenericResultCard.Visibility = Visibility.Visible;
        CustomerCardPanel.Visibility = Visibility.Collapsed;
        ScopedActionPanel.Visibility = Visibility.Collapsed;
        ResultTitle.Text = CurrentLanguage() == DataLenseLanguage.English ? "Result" : "Resultaat";
        ResultBadge.Text = result.Decision;
        ChunksText.Text = result.ChunksActivated.ToString("N0", culture);
        BlobBytesText.Text = result.BlobBytesActivated.ToString("N0", culture);
        PayloadBytesText.Text = result.PayloadBytes.ToString("N0", culture);
        bool workflowLayer = result.ReaderStatus.Contains("mutable customer layer", StringComparison.OrdinalIgnoreCase)
            || result.Intent.StartsWith("customer_workflow:", StringComparison.OrdinalIgnoreCase);
        ElapsedLabel.Text = workflowLayer
            ? (CurrentLanguage() == DataLenseLanguage.English ? "mutable workflow layer" : "mutable workflowlaag")
            : (CurrentLanguage() == DataLenseLanguage.English ? "elapsed" : "tijd");
        ElapsedText.Text = result.ElapsedMicroseconds == 0
            ? (workflowLayer ? "< 0,40 ms" : "0 ms")
            : (result.ElapsedMicroseconds / 1000.0).ToString("N2", culture) + " ms";
        ReaderStatusText.Text = result.Allowed ? "ACTIEF" : "GEWEIGERD";
        ReaderContextText.Text = ReaderContextLabel(result);
        ReaderAuditText.Text = result.Allowed ? "Ja" : "Ja";
        ReaderTtlText.Text = result.Intent == "customer_action:close_customer" ? "-" : "30 min";
        DecisionPanel.BorderBrush = result.Allowed ? BrushFrom(AccentBorderColor()) : BrushFrom(RefusalBorderColor());
        ActiveChunksText.Text = result.ChunksActivated.ToString("N0", culture);
        LogAuditEvent(result.Intent, result.Decision + " - " + Shorten(result.Question, 54), result.Decision);
        CaptureInvoiceSelection(result);

        if (result.Allowed && IsCustomerContextIntent(result.Intent))
        {
            SetActiveCustomer(ExtractCustomerId(result.Answer));
            RenderCustomerCard(result.Answer);
        }

        if (result.Allowed && result.Intent == "customer_action:close_customer")
            ClearActiveCustomer();

        if (result.Allowed && result.Intent.StartsWith("customer_action:", StringComparison.OrdinalIgnoreCase))
            LogCustomerEvent(result.Intent.Replace("customer_action:", "", StringComparison.OrdinalIgnoreCase));
    }

    private void ApplyLanguageText()
    {
        bool english = CurrentLanguage() == DataLenseLanguage.English;
        ReaderStatusLabel.Text = english ? "READER STATUS" : "READERSTATUS";
        if (ReaderStatusText.Text == "READER ACTIVE - no chunks activated")
            ReaderStatusText.Text = english ? "READER ACTIVE - no chunks activated" : "READER ACTIEF - geen chunks geactiveerd";
        RoleLabel.Text = english ? "Role" : "Rol";
        LanguageLabel.Text = english ? "Language" : "Taal";
        ThemeLabel.Text = english ? "Theme" : "Thema";
        DemoResetButton.Content = english ? "Reset demo" : "Demo reset";
        QuestionLabel.Text = english ? "Question" : "Vraag";
        RunButton.Content = english ? "Run Query" : "Vraag uitvoeren";
        SuggestedLabel.Text = english ? "Suggested" : "Suggesties";
        PresetCityButton.Content = english ? "Tilburg customers" : "Tilburg klanten";
        PresetCustomerButton.Content = english ? "Open customer card" : "Open klantkaart";
        PresetRevenueButton.Content = english ? "Revenue Breda" : "Omzet Breda";
        PresetBuildIndexButton.Content = english ? "microLLEM postcode index" : "microLLEM postcode-index";
        UpdateDemoRouteButton();
        IncomingFromLabel.Text = english ? "Incoming from" : "Inkomend van";
        IncomingCallButton.Content = english ? "Call" : "Bel";
        OpenCustomerLabel.Text = english ? "Open customer" : "Open klant";
        OpenCustomerButton.Content = english ? "Open" : "Open";
        LabPacksLabel.Text = english ? "Lab packs" : "Lab-packs";
        AccessBudgetNoticeText.Text = english
            ? "Search and view actions are logged for privacy audit."
            : "Zoek- en kijkacties worden gelogd voor privacy-audit.";
        CustomerPanelLabel.Text = english ? "Customer session" : "Klantsessie";
        SessionScopeText.Text = _activeCustomerId is null
            ? (english ? "No customer context active" : "Geen klantcontext actief")
            : (english ? "Scoped to one customer" : "Scope: een klant");
        ConversationLabel.Text = english ? "Conversation" : "Gesprek";
        ActionsLabel.Text = english ? "Scoped actions" : "Klantacties";
        AddNoteButton.Content = english ? "Contact note" : "Contactnotitie";
        ShowInvoicesButton.Content = english ? "Show invoices" : "Facturen tonen";
        SelectedInvoiceLabel.Text = english ? "Selected invoice" : "Geselecteerde factuur";
        PreviousInvoiceButton.Content = english ? "Previous" : "Vorige";
        NextInvoiceButton.Content = english ? "Next" : "Volgende";
        OpenSelectedInvoiceButton.Content = english ? "Open selected invoice" : "Open geselecteerde factuur";
        ResendInvoiceButton.Content = english ? "Resend invoice" : "Factuur opnieuw";
        InvoiceDisputeButton.Content = english ? "Dispute invoice" : "Factuur betwisten";
        OfferButton.Content = english ? "Limited offer" : "Limited offer";
        CancelSubscriptionButton.Content = english ? "Cancel subscription" : "Abonnement opzeggen";
        ChangeSubscriptionButton.Content = english ? "Change subscription" : "Abonnement wijzigen";
        DeviceExchangeButton.Content = english ? "Device exchange" : "Toestel-omruil";
        EscalateButton.Content = english ? "Escalate complaint" : "Klacht escaleren";
        CallbackButton.Content = english ? "Schedule callback" : "Terugbel-afspraak";
        DpoHoldButton.Content = english ? "Set DPO hold" : "DPO-hold zetten";
        CompleteActionButton.Content = english ? "Complete open action" : "Open actie afronden";
        CancelPendingActionButton.Content = english ? "Cancel open action" : "Open actie annuleren";
        CloseCustomerButton.Content = english ? "Close customer" : "Sluit klant";
        LiveAuditLabel.Text = english ? "Live audit" : "Live audit";
        CopyAuditButton.Content = english ? "Copy" : "Kopieer";
        ExportAuditButton.Content = english ? "Export" : "Export";
        CustomerHistoryLabel.Text = english ? "Customer history" : "Klanthistorie";
        HardwareLossButton.Content = english ? "Simulate context loss" : "Simuleer context-verlies";
        CancelScopedActionButton.Content = english ? "Cancel" : "Annuleer";
        CommitScopedActionButton.Content = english ? "Commit" : "Commit";
        ScopedActionDetailsLabel.Text = english ? "Note / instruction" : "Notitie / instructie";
        TodayButton.Content = english ? "Today" : "Vandaag";
        TomorrowButton.Content = english ? "Tomorrow" : "Morgen";
        HardwarePanelLabel.Text = english ? "Hardware context" : "Hardware-context";
        ContextPolicyText.Text = english ? "Policy" : "Beleid";
        IntentLabel.Text = "Intent";
        DecisionLabel.Text = english ? "Decision" : "Besluit";
        AnswerLabel.Text = english ? "Answer" : "Antwoord";
        ChunksLabel.Text = "chunks";
        BlobBytesLabel.Text = english ? "blob bytes" : "blob-bytes";
        PayloadBytesLabel.Text = english ? "payload bytes" : "payload-bytes";
        ElapsedLabel.Text = english ? "elapsed" : "tijd";
        if (AnswerText.Text == "Select a role and run a question." || AnswerText.Text == "Kies een rol en voer een vraag uit.")
            AnswerText.Text = english ? "Select a role and run a question." : "Kies een rol en voer een vraag uit.";
        UpdateSelectedInvoiceUi();
    }

    private DataLenseLanguage CurrentLanguage()
    {
        return LanguageCombo.SelectedItem is ComboBoxItem item
            && string.Equals(item.Content as string, "English", StringComparison.Ordinal)
            ? DataLenseLanguage.English
            : DataLenseLanguage.Dutch;
    }

    private bool IsLightTheme()
    {
        return ThemeCombo.SelectedItem is ComboBoxItem item
            && string.Equals(item.Content as string, "Light", StringComparison.Ordinal);
    }

    private void ApplyTheme()
    {
        bool light = IsLightTheme();
        Background = BrushFrom(light ? "#F4F7FA" : "#050B0F");
        SetBrush("ShellBrush", light ? "#F4F7FA" : "#050B0F");
        SetBrush("NavBrush", light ? "#0B1B27" : "#07131B");
        SetBrush("PanelBrush", light ? "#FFFFFF" : "#09131A");
        SetBrush("PanelAltBrush", light ? "#EEF3F6" : "#0D1822");
        SetBrush("BorderBrush", light ? "#CAD7DF" : "#1A3340");
        SetBrush("AccentBrush", light ? "#007C72" : "#00E0C0");
        SetBrush("TextBrush", light ? "#102028" : "#E8F2F4");
        SetBrush("MutedBrush", light ? "#5D6F78" : "#8BA1AB");
        SetBrush("DangerBrush", light ? "#B42336" : "#FF7D8F");

        ReaderStatusPanel.Background = BrushFrom(light ? "#FFFFFF" : "#062C2B");
        ReaderStatusPanel.BorderBrush = BrushFrom(light ? "#00A99A" : "#0A5F58");
        ReaderStatusLabel.Foreground = BrushFrom(light ? "#007C72" : "#00E0C0");
        ReaderStatusText.Foreground = BrushFrom(light ? "#102028" : "#E8F2F4");
        QuestionText.Background = BrushFrom(light ? "#FFFFFF" : "#061017");
        QuestionText.Foreground = BrushFrom(TextColor());
        IncomingFromText.Background = BrushFrom(light ? "#FFFFFF" : "#061017");
        IncomingFromText.Foreground = BrushFrom(TextColor());
        OpenCustomerText.Background = BrushFrom(light ? "#FFFFFF" : "#061017");
        OpenCustomerText.Foreground = BrushFrom(TextColor());
        ScopedActionDueDateText.Background = BrushFrom("#FFFFFF");
        ScopedActionDueDateText.Foreground = BrushFrom("#102028");
        ScopedActionDueDateText.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");
        ScopedActionDetailsText.Background = BrushFrom(light ? "#FFFFFF" : "#061017");
        ScopedActionDetailsText.Foreground = BrushFrom(TextColor());
        ScopedActionDetailsText.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");
        ScopedActionCategoryCombo.Background = BrushFrom(light ? "#FFFFFF" : "#0D1822");
        ScopedActionCategoryCombo.Foreground = BrushFrom("#102028");
        ScopedActionCategoryCombo.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");
        ScopedActionDatePicker.Background = BrushFrom(light ? "#FFFFFF" : "#0D1822");
        ScopedActionDatePicker.Foreground = BrushFrom("#102028");
        ScopedActionDatePicker.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");
        RunButton.Background = BrushFrom(light ? "#00B8A6" : "#00E0C0");
        RunButton.Foreground = BrushFrom("#061012");
        IncomingCallButton.Background = BrushFrom(light ? "#E7F7F5" : "#0A342F");
        IncomingCallButton.Foreground = BrushFrom(light ? "#006E65" : "#66FFF0");
        OpenCustomerButton.Background = BrushFrom(light ? "#E7F7F5" : "#0A342F");
        OpenCustomerButton.Foreground = BrushFrom(light ? "#006E65" : "#66FFF0");
        AnswerText.Background = Brushes.Transparent;
        AnswerText.Foreground = BrushFrom(TextColor());
        RoleCombo.Background = BrushFrom(light ? "#FFFFFF" : "#0D1822");
        LanguageCombo.Background = BrushFrom(light ? "#FFFFFF" : "#0D1822");
        ThemeCombo.Background = BrushFrom(light ? "#FFFFFF" : "#0D1822");
        RoleCombo.Foreground = BrushFrom("#102028");
        LanguageCombo.Foreground = BrushFrom("#102028");
        ThemeCombo.Foreground = BrushFrom("#102028");
        RoleCombo.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");
        LanguageCombo.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");
        ThemeCombo.BorderBrush = BrushFrom(light ? "#CAD7DF" : "#1A3340");

        PresetCityButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        PresetCustomerButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        PresetRevenueButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        PresetBuildIndexButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        PresetCityButton.Foreground = BrushFrom(TextColor());
        PresetCustomerButton.Foreground = BrushFrom(TextColor());
        PresetRevenueButton.Foreground = BrushFrom(TextColor());
        PresetBuildIndexButton.Foreground = BrushFrom(TextColor());
        PresetRefusalButton.Background = BrushFrom(light ? "#DFF8F3" : "#063F39");
        PresetRefusalButton.Foreground = BrushFrom(light ? "#006E65" : "#66FFF0");
        AddNoteButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        ShowInvoicesButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        OpenSelectedInvoiceButton.Background = BrushFrom(light ? "#E7F7F5" : "#0A342F");
        PreviousInvoiceButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        NextInvoiceButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        ResendInvoiceButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        InvoiceDisputeButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        OfferButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        CancelSubscriptionButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        ChangeSubscriptionButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        DeviceExchangeButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        EscalateButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        CallbackButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        DpoHoldButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        CompleteActionButton.Background = BrushFrom(light ? "#E7F7F5" : "#0A342F");
        CancelPendingActionButton.Background = BrushFrom(light ? "#F7DDE2" : "#2A1116");
        CopyAuditButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        ExportAuditButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        AddNoteButton.Foreground = BrushFrom(TextColor());
        ShowInvoicesButton.Foreground = BrushFrom(TextColor());
        OpenSelectedInvoiceButton.Foreground = BrushFrom(light ? "#006E65" : "#66FFF0");
        PreviousInvoiceButton.Foreground = BrushFrom(TextColor());
        NextInvoiceButton.Foreground = BrushFrom(TextColor());
        TodayButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        TomorrowButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        NextWeekButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        TodayButton.Foreground = BrushFrom(TextColor());
        TomorrowButton.Foreground = BrushFrom(TextColor());
        NextWeekButton.Foreground = BrushFrom(TextColor());
        ResendInvoiceButton.Foreground = BrushFrom(TextColor());
        InvoiceDisputeButton.Foreground = BrushFrom(TextColor());
        OfferButton.Foreground = BrushFrom(TextColor());
        CancelSubscriptionButton.Foreground = BrushFrom(TextColor());
        ChangeSubscriptionButton.Foreground = BrushFrom(TextColor());
        DeviceExchangeButton.Foreground = BrushFrom(TextColor());
        EscalateButton.Foreground = BrushFrom(TextColor());
        CallbackButton.Foreground = BrushFrom(TextColor());
        DpoHoldButton.Foreground = BrushFrom(TextColor());
        CompleteActionButton.Foreground = BrushFrom(light ? "#006E65" : "#66FFF0");
        CancelPendingActionButton.Foreground = BrushFrom(light ? "#7C1D2B" : "#F1BEC7");
        CopyAuditButton.Foreground = BrushFrom(TextColor());
        ExportAuditButton.Foreground = BrushFrom(TextColor());
        CloseCustomerButton.Background = BrushFrom(light ? "#F7DDE2" : "#2A1116");
        CloseCustomerButton.Foreground = BrushFrom(light ? "#7C1D2B" : "#F1BEC7");
        CloseCustomerButtonRight.Background = BrushFrom(light ? "#F7DDE2" : "#2A1116");
        CloseCustomerButtonRight.Foreground = BrushFrom(light ? "#7C1D2B" : "#F1BEC7");
        HardwareLossButton.Background = BrushFrom(light ? "#F7DDE2" : "#2A1116");
        HardwareLossButton.Foreground = BrushFrom(light ? "#7C1D2B" : "#F1BEC7");
        CancelScopedActionButton.Background = BrushFrom(light ? "#EFF5F7" : "#11252D");
        CancelScopedActionButton.Foreground = BrushFrom(TextColor());
        CommitScopedActionButton.Background = BrushFrom(light ? "#00B8A6" : "#00E0C0");
        CommitScopedActionButton.Foreground = BrushFrom("#061012");
        ApplyCategoryButtonTheme();
    }

    private void SetBrush(string key, string color)
    {
        Resources[key] = BrushFrom(color);
    }

    private string TextColor()
    {
        return IsLightTheme() ? "#102028" : "#E8F2F4";
    }

    private string AccentColor()
    {
        return IsLightTheme() ? "#007C72" : "#00E0C0";
    }

    private string AccentBorderColor()
    {
        return IsLightTheme() ? "#009B8F" : "#00B6A0";
    }

    private string RefusalColor()
    {
        return IsLightTheme() ? "#B42336" : "#FF7D8F";
    }

    private string RefusalTextColor()
    {
        return IsLightTheme() ? "#7C1D2B" : "#F1BEC7";
    }

    private string RefusalBorderColor()
    {
        return IsLightTheme() ? "#D94A5F" : "#8E2735";
    }

    private CultureInfo CurrentCulture()
    {
        return CurrentLanguage() == DataLenseLanguage.English
            ? CultureInfo.GetCultureInfo("en-US")
            : CultureInfo.GetCultureInfo("nl-NL");
    }

    private string PresetQuestion(string dutch, string english)
    {
        return CurrentLanguage() == DataLenseLanguage.English ? english : dutch;
    }

    private void UpdateDemoRouteButton()
    {
        if (PresetRefusalButton is null)
            return;

        bool english = CurrentLanguage() == DataLenseLanguage.English;
        PresetRefusalButton.Content = _demoRouteStep switch
        {
            0 => english ? "Demo route: start" : "Demo-route starten",
            1 => english ? "Route: incoming call" : "Route: inkomende oproep",
            2 => english ? "Route: show invoices" : "Route: facturen tonen",
            3 => english ? "Route: open invoice" : "Route: factuur openen",
            4 => english ? "Route: dispute invoice" : "Route: factuur betwisten",
            5 => english ? "Route: workflow question" : "Route: workflowvraag",
            6 => english ? "Route: finance aggregate" : "Route: financiële aggregate",
            7 => english ? "Route: forbidden export" : "Route: verboden export",
            8 => english ? "Route: context loss" : "Route: context-verlies",
            _ => english ? "Route: reset" : "Route: reset"
        };
    }

    private string CurrentRole()
    {
        return RoleCombo.SelectedItem is ComboBoxItem item && item.Content is string value
            ? value
            : "Klantenservice";
    }

    private void SelectRole(string role)
    {
        foreach (object item in RoleCombo.Items)
        {
            if (item is ComboBoxItem comboBoxItem && string.Equals(comboBoxItem.Content as string, role, StringComparison.Ordinal))
            {
                RoleCombo.SelectedItem = comboBoxItem;
                return;
            }
        }
    }

    private bool RequireActiveCustomer()
    {
        if (_activeCustomerId is not null)
            return true;

        AnswerText.Text = PresetQuestion(
            "Open eerst exact een klant, bijvoorbeeld `Open klant 00000008`. Klantacties werken alleen binnen een actieve runtime-scope.",
            "Open exactly one customer first, for example `Open customer 00000008`. Customer actions only work inside an active runtime scope.");
        IntentText.Text = "customer_runtime_required";
        DecisionText.Text = "NEEDS_CONTEXT";
        ReaderStatusText.Text = "READER ACTIVE - no customer context activated";
        return false;
    }

    private void SetSelectedInvoice(string? invoiceRef)
    {
        if (string.IsNullOrWhiteSpace(invoiceRef))
        {
            _visibleInvoiceRefs.Clear();
            _selectedInvoiceRef = null;
            _selectedInvoiceIndex = -1;
            UpdateSelectedInvoiceUi();
            return;
        }

        _selectedInvoiceRef = string.IsNullOrWhiteSpace(invoiceRef)
            ? null
            : invoiceRef.Trim().TrimEnd('.', ',', ';', ':', ')', ']').ToUpperInvariant();
        _selectedInvoiceIndex = _selectedInvoiceRef is null
            ? -1
            : _visibleInvoiceRefs.FindIndex(value => string.Equals(value, _selectedInvoiceRef, StringComparison.OrdinalIgnoreCase));
        UpdateSelectedInvoiceUi();
    }

    private void UpdateSelectedInvoiceUi()
    {
        if (SelectedInvoiceText is null || OpenSelectedInvoiceButton is null || PreviousInvoiceButton is null || NextInvoiceButton is null)
            return;

        bool english = CurrentLanguage() == DataLenseLanguage.English;
        bool hasInvoice = _activeCustomerId is not null && !string.IsNullOrWhiteSpace(_selectedInvoiceRef);
        string position = hasInvoice && _selectedInvoiceIndex >= 0 && _visibleInvoiceRefs.Count > 0
            ? $" ({_selectedInvoiceIndex + 1}/{_visibleInvoiceRefs.Count})"
            : string.Empty;
        SelectedInvoiceText.Text = hasInvoice
            ? _selectedInvoiceRef! + position
            : (english ? "No invoice selected" : "Geen factuur geselecteerd");
        PreviousInvoiceButton.IsEnabled = hasInvoice && _visibleInvoiceRefs.Count > 1;
        NextInvoiceButton.IsEnabled = hasInvoice && _visibleInvoiceRefs.Count > 1;
        OpenSelectedInvoiceButton.IsEnabled = hasInvoice;
        OpenSelectedInvoiceButton.ToolTip = hasInvoice
            ? null
            : PresetQuestion("Toon of open eerst een factuur.", "Show or open an invoice first.");
    }

    private void CaptureInvoiceSelection(DataLenseQueryResult result)
    {
        if (!result.Allowed)
            return;

        bool invoiceResult = result.Intent.Contains("invoice_context", StringComparison.OrdinalIgnoreCase)
            || result.Intent.Contains("invoice_summary_shard", StringComparison.OrdinalIgnoreCase)
            || result.Intent.Contains("invoice_indexed8", StringComparison.OrdinalIgnoreCase)
            || result.Intent.Contains("invoice_detail", StringComparison.OrdinalIgnoreCase);
        if (!invoiceResult)
            return;

        if (result.Intent.Contains("invoice_context", StringComparison.OrdinalIgnoreCase)
            || result.Intent.Contains("invoice_summary_shard", StringComparison.OrdinalIgnoreCase)
            || result.Intent.Contains("invoice_indexed8", StringComparison.OrdinalIgnoreCase))
            SetVisibleInvoices(ExtractInvoiceRefs(result.Answer));

        string? invoiceRef = ExtractInvoiceRef(result.Answer);
        if (invoiceRef is null)
            return;

        SetSelectedInvoice(invoiceRef);
        LogAuditEvent("invoice_selection", $"Factuur {invoiceRef} geselecteerd voor klant {_activeCustomerId ?? "-"}");
    }

    private void SetVisibleInvoices(IReadOnlyList<string> invoiceRefs)
    {
        _visibleInvoiceRefs.Clear();
        foreach (string invoiceRef in invoiceRefs)
        {
            if (!_visibleInvoiceRefs.Any(existing => string.Equals(existing, invoiceRef, StringComparison.OrdinalIgnoreCase)))
                _visibleInvoiceRefs.Add(invoiceRef);
        }
    }

    private void SelectVisibleInvoice(int delta)
    {
        if (_visibleInvoiceRefs.Count == 0)
            return;

        int current = _selectedInvoiceIndex >= 0 ? _selectedInvoiceIndex : 0;
        int next = (current + delta + _visibleInvoiceRefs.Count) % _visibleInvoiceRefs.Count;
        SetSelectedInvoice(_visibleInvoiceRefs[next]);
    }

    private static string? ExtractInvoiceRef(string text)
    {
        return ExtractInvoiceRefs(text).FirstOrDefault();
    }

    private static IReadOnlyList<string> ExtractInvoiceRefs(string text)
    {
        var refs = new List<string>();
        foreach (string token in (text ?? string.Empty).Split([' ', '|', '`', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = token.Trim().Trim(',', '.', ';', ':', ')', ']', '[');
            if (candidate.StartsWith("TN-20", StringComparison.OrdinalIgnoreCase)
                && candidate.Count(ch => ch == '-') >= 2)
            {
                string normalized = candidate.ToUpperInvariant();
                if (!refs.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                    refs.Add(normalized);
            }
        }

        return refs;
    }

    private void RunCustomerWorkflow(string dutch, string english)
    {
        if (!RequireActiveCustomer())
            return;

        SelectRole("Klantenservice");
        QuestionText.Text = PresetQuestion(dutch, english);
        RunCurrentQuery();
    }

    private void ShowScopedAction(string action)
    {
        if (!RequireActiveCustomer())
            return;

        if (!CustomerMutableStore.CanStartAction(_activeCustomerId!, action, CurrentRole(), out string reason))
        {
            RefuseScopedAction(action, reason);
            return;
        }

        _pendingScopedAction = action;
        GenericResultCard.Visibility = Visibility.Collapsed;
        CustomerCardPanel.Visibility = Visibility.Collapsed;
        ScopedActionPanel.Visibility = Visibility.Visible;

        ScopedActionTitleText.Text = ActionLabel(action);
        ScopedActionSubtitleText.Text = PresetQuestion(
            $"Klant {_activeCustomerId} | gesprek {ConversationIdText.Text}",
            $"Customer {_activeCustomerId} | conversation {ConversationIdText.Text}");
        ScopedActionIntroText.Text = ActionIntro(action);
        ScopedActionDetailsText.Text = DefaultActionDetails(action);
        ScopedActionDueDateText.Text = DefaultDueDate(action);
        ScopedActionDatePicker.SelectedDate = DefaultSelectedDate(action);
        SelectCategory(DefaultCategory(action));
        IntentText.Text = "scoped_action:" + action;
        DecisionText.Text = "READY_TO_COMMIT";
        ReaderContextText.Text = "Customer write scope";
        LogAuditEvent("scoped_action_open", $"{ActionLabel(action)} geopend voor klant {_activeCustomerId}");
    }

    private void RefuseScopedAction(string action, string reason)
    {
        Render(new DataLenseQueryResult(
            false,
            CurrentRole(),
            ActionLabel(action),
            "customer_action_refused:state_guard",
            "REFUSED",
            PresetQuestion($"REFUSED: {reason}", $"REFUSED: {reason}"),
            0,
            0,
            0,
            0,
            "CUSTOMER ACTION REFUSED - state guard"));
        GenericResultCard.Visibility = Visibility.Collapsed;
        CustomerCardPanel.Visibility = Visibility.Visible;
        ScopedActionPanel.Visibility = Visibility.Collapsed;
        ApplyCustomerMutations(_activeCustomerId!);
        MicroLlemAuditLog.AppendCustomerAction(CurrentRole(), _activeCustomerId!, action, "REFUSED_STATE_GUARD");
        LogAuditEvent("customer_action_refused", $"{ActionLabel(action)} geweigerd voor klant {_activeCustomerId}: {reason}", "REFUSED");
    }

    private void SetActiveCustomer(string? customerId)
    {
        if (string.IsNullOrWhiteSpace(customerId))
            return;

        bool isNewCustomer = !string.Equals(_activeCustomerId, customerId, StringComparison.Ordinal);
        _activeCustomerId = customerId;
        _activeCustomerOpenedAt = DateTimeOffset.Now;
        if (isNewCustomer)
        {
            CustomerAccessBudgetSnapshot snapshot = CustomerAccessBudgetStore.AppendOpen(CurrentUser, CurrentRole(), customerId);
            RenderAccessBudget(snapshot);
            _customerEvents.Clear();
            LogCustomerEvent("klantcontext geopend");
            LogAuditEvent("customer_access_budget_open", $"Vandaag geopend {snapshot.TodayOpened}/{snapshot.SoftLimit}; klant {customerId}");
            ReloadCustomerHistory(customerId);
        }

        bool english = CurrentLanguage() == DataLenseLanguage.English;
        ActiveCustomerText.Text = english ? "Customer " + customerId : "Klant " + customerId;
        SessionScopeText.Text = english
            ? "Scoped to one customer"
            : "Scope: een klant";
        TtlText.Text = "TTL: 30 min";
        RuntimeScopeText.Text = english ? "Scope: customer context" : "Scope: klantcontext";
        ApplyActionAvailability(customerId);
        UpdateSelectedInvoiceUi();
    }

    private void ClearActiveCustomer()
    {
        _activeCustomerId = null;
        _activeCustomerOpenedAt = null;
        bool english = CurrentLanguage() == DataLenseLanguage.English;
        ActiveCustomerText.Text = english ? "No customer active" : "Geen klant actief";
        SessionScopeText.Text = english
            ? "No customer context active"
            : "Geen klantcontext actief";
        TtlText.Text = english ? "TTL: inactive" : "TTL: niet actief";
        RuntimeScopeText.Text = english ? "Scope: none" : "Scope: geen";
        SetSelectedInvoice(null);
        ApplyActionAvailability(null);
    }

    private void RenderCustomerCard(string answer)
    {
        GenericResultCard.Visibility = Visibility.Collapsed;
        CustomerCardPanel.Visibility = Visibility.Visible;

        string id = ExtractCustomerId(answer) ?? "00000000";
        string name = ExtractBetween(answer, "|", "\r\n") ?? ExtractBetween(answer, "|", "\n") ?? "-";
        ResultTitle.Text = "Klantkaart " + id + "  |  " + name.Trim();
        ResultBadge.Text = "ACTIEF";

        CustomerAddressText.Text = ExtractValue(answer, "Adres") + ", " + ExtractValue(answer, "Plaats");
        string contact = ExtractValue(answer, "Contact");
        string[] parts = contact.Split('|', StringSplitOptions.TrimEntries);
        CustomerEmailText.Text = parts.Length > 0 ? parts[0] : "-";
        CustomerPhoneText.Text = parts.Length > 1 ? parts[1] : "-";
        MobileProductText.Text = ExtractValue(answer, "Mobiel").Replace("  ", " ", StringComparison.Ordinal);
        FixedProductText.Text = ExtractValue(answer, "Vast").Replace("  ", " ", StringComparison.Ordinal);
        CustomerStatusText.Text = "Actief";
        MobileStatusText.Text = "Actief";
        FixedStatusText.Text = "Actief";
        LastCustomerActionText.Text = "Audit actief";
        CustomerMutationPanel.Visibility = Visibility.Collapsed;
        CustomerMutationText.Text = "-";
        MobileFeeText.Text = ExtractEuro(MobileProductText.Text);
        FixedFeeText.Text = ExtractEuro(FixedProductText.Text);
        InvoiceTotalText.Text = ExtractValue(answer, "Totaal").Replace(" facturen", "", StringComparison.Ordinal);
        InvoiceOpenCountText.Text = ExtractValue(answer, "Open").Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "-";
        InvoiceOpenAmountText.Text = ExtractEuro(ExtractValue(answer, "Open"));
        InvoiceLifetimeText.Text = ExtractEuro(ExtractValue(answer, "Lifetime"));
        ApplyCustomerMutations(id);
        RenderCustomerHistory();
    }

    private void BlockSecondCustomer(string requestedCustomerId)
    {
        LogAuditEvent("multi_customer_block", $"Poging klant {requestedCustomerId} te openen terwijl {_activeCustomerId} actief is", "BLOCKED");
        Render(new DataLenseQueryResult(
            false,
            CurrentRole(),
            QuestionText.Text,
            "customer_runtime:single_customer_guard",
            "NEEDS_CLOSE",
            PresetQuestion(
                $"Sluit eerst klant {_activeCustomerId} voordat klant {requestedCustomerId} wordt geopend. DataLens houdt bewust maar één klantcontext tegelijk actief.",
                $"Close customer {_activeCustomerId} before opening customer {requestedCustomerId}. DataLens intentionally keeps only one customer context active at a time."),
            0,
            0,
            0,
            0,
            "CUSTOMER CONTEXT BLOCKED - one active customer guard"));
    }

    private bool IsSecondCustomerOpenAttempt(string question, out string requestedCustomerId)
    {
        requestedCustomerId = string.Empty;
        if (_activeCustomerId is null)
            return false;

        string normalized = (question ?? string.Empty).ToLowerInvariant();
        bool openIntent = ContainsToken(normalized, "open")
            && (normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("klantkaart", StringComparison.OrdinalIgnoreCase));
        if (!openIntent)
            return false;

        foreach (string token in normalized.Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length is >= 1 and <= 12)
            {
                requestedCustomerId = digits.PadLeft(8, '0');
                return !string.Equals(requestedCustomerId, _activeCustomerId, StringComparison.Ordinal);
            }
        }

        return false;
    }

    private static bool TryExtractCustomerOpenRequest(string question, out string customerId)
    {
        customerId = string.Empty;
        string normalized = (question ?? string.Empty).ToLowerInvariant();
        if (normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aantal", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("how many", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("count", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("tussen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("between", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("boven", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ouder dan", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("langer dan", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("welke klanten", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("which customers", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("openstaand", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("openstaande", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        bool openIntent = ContainsToken(normalized, "open")
            && (normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("klantkaart", StringComparison.OrdinalIgnoreCase));
        if (!openIntent)
            return false;

        foreach (string token in normalized.Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length is >= 1 and <= 12)
            {
                customerId = digits.PadLeft(8, '0');
                return true;
            }
        }

        return false;
    }

    private string ExpandActiveCustomerInvoiceListQuestion(string question)
    {
        string safeQuestion = question ?? string.Empty;
        string? activeCustomerId = ResolveActiveCustomerIdForRouting();
        if (string.IsNullOrWhiteSpace(activeCustomerId))
            return safeQuestion;

        if (!LooksLikeInvoiceListQuestion(safeQuestion) || HasCustomerNumberToken(safeQuestion.ToLowerInvariant()))
            return safeQuestion;

        return CurrentLanguage() == DataLenseLanguage.English
            ? safeQuestion.Trim() + " customer " + activeCustomerId
            : safeQuestion.Trim() + " klant " + activeCustomerId;
    }

    private static bool LooksLikeInvoiceListQuestion(string question)
    {
        string normalized = (question ?? string.Empty).ToLowerInvariant();
        bool invoiceListTerm = normalized.Contains("factur", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoices", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoice list", StringComparison.OrdinalIgnoreCase);
        bool detailTerm = normalized.Contains("tn-20", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("detail", StringComparison.OrdinalIgnoreCase);
        return invoiceListTerm && !detailTerm;
    }

    private string? ResolveActiveCustomerIdForRouting()
    {
        if (!string.IsNullOrWhiteSpace(_activeCustomerId))
            return _activeCustomerId;

        return ExtractFirstCustomerIdToken(ActiveCustomerText.Text)
            ?? ExtractFirstCustomerIdToken(ResultTitle.Text);
    }

    private string? ResolveInvoiceCustomerIdForRouting(string question)
    {
        return ExtractFirstCustomerIdToken(question)
            ?? ResolveActiveCustomerIdForRouting();
    }

    private string EnsureInvoiceQuestionHasCustomer(string question, string customerId, string customerWord)
    {
        string trimmed = (question ?? string.Empty).Trim();
        if (HasCustomerNumberToken(trimmed.ToLowerInvariant()))
            return trimmed;

        return trimmed + " " + customerWord + " " + customerId;
    }

    private void RenderInvoiceContextUnavailable(string customerId)
    {
        Render(new DataLenseQueryResult(
            false,
            CurrentRole(),
            QuestionText.Text,
            "invoice_context:needs_projection",
            "NEEDS_PROJECTION",
            PresetQuestion(
                "Factuurcontext voor klant " + customerId + " staat nog niet op deze carrier. Voeg de invoice-summary/detail shardlaag via Mother toe; daarna werkt deze klant zonder per-klant hotpack.",
                "Invoice context for customer " + customerId + " is not on this carrier yet. Add the invoice-summary/detail shard layer through Mother; after that this customer works without a per-customer hotpack."),
            0,
            0,
            0,
            0,
            "READER ACTIVE - invoice context projection missing"));
    }

    private static string? ExtractFirstCustomerIdToken(string text)
    {
        foreach (string token in (text ?? string.Empty).Split([' ', '|', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length == 8)
                return digits;
        }

        return null;
    }

    private static bool HasCustomerNumberToken(string normalized)
    {
        foreach (string token in normalized.Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length is >= 1 and <= 12)
                return true;
        }

        return false;
    }

    private static bool ContainsToken(string normalized, string token)
    {
        return normalized
            .Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Any(part => string.Equals(part, token, StringComparison.OrdinalIgnoreCase));
    }

    private void RenderAccessBudget(CustomerAccessBudgetSnapshot snapshot)
    {
        bool english = CurrentLanguage() == DataLenseLanguage.English;
        AccessBudgetText.Text = english
            ? $"Customer cards today: {snapshot.TodayOpened}/{snapshot.SoftLimit}"
            : $"Klantkaarten vandaag: {snapshot.TodayOpened}/{snapshot.SoftLimit}";
        AccessBudgetNoticeText.Text = english
            ? "Only customer-card openings count; aggregate queries do not. Search and view actions are logged."
            : "Alleen klantkaart-openingen tellen; aggregaatvragen niet. Zoek- en kijkacties worden gelogd.";
        AccessBudgetText.Foreground = snapshot.TodayOpened >= snapshot.SoftLimit
            ? BrushFrom(RefusalColor())
            : BrushFrom(TextColor());
    }

    private void LogAuditEvent(string eventName, string detail, string decision = "ALLOWED")
    {
        string line = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture)
            + "  "
            + eventName
            + "  "
            + detail;
        _auditEvents.Insert(0, line);
        while (_auditEvents.Count > 8)
            _auditEvents.RemoveAt(_auditEvents.Count - 1);

        LiveAuditText.Text = string.Join(Environment.NewLine, _auditEvents);
        MicroLlemAuditLog.AppendDemoEvent(CurrentRole(), eventName, detail, decision);
    }

    private void LogCustomerEvent(string detail)
    {
        if (_activeCustomerId is null)
            return;

        _customerEvents.Insert(0, DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "  " + detail);
        while (_customerEvents.Count > 10)
            _customerEvents.RemoveAt(_customerEvents.Count - 1);
        RenderCustomerHistory();
    }

    private void RenderCustomerHistory()
    {
        CustomerHistoryText.Text = _customerEvents.Count == 0
            ? PresetQuestion("Nog geen acties in deze runtime.", "No actions in this runtime yet.")
            : string.Join(Environment.NewLine, _customerEvents);
    }

    private void ReloadCustomerHistory(string customerId)
    {
        _customerEvents.Clear();
        foreach (CustomerMutation mutation in CustomerMutableStore.RecentForCustomer(customerId))
            _customerEvents.Add(CustomerMutableStore.FormatHistoryLine(mutation));
        RenderCustomerHistory();
    }

    private void ApplyCustomerMutations(string customerId)
    {
        IReadOnlyList<CustomerMutation> mutations = CustomerMutableStore.RecentForCustomer(customerId, 50);
        CustomerActionState state = CustomerMutableStore.GetState(customerId);

        CustomerStatusText.Text = state.SubscriptionCancelled ? "Opgezegd" : "Actief";
        MobileStatusText.Text = state.SubscriptionCancelled ? "Beeindigd" : "Actief";
        FixedStatusText.Text = state.SubscriptionCancelled ? "Beeindigd" : "Actief";

        if (mutations.Count == 0)
        {
            CustomerMutationPanel.Visibility = Visibility.Collapsed;
            CustomerMutationText.Text = "-";
            ApplyActionAvailability(customerId);
            return;
        }

        var stateLines = new List<string>();
        foreach (CustomerMutation mutation in CustomerMutableStore.ActiveMutations(customerId))
        {
            string due = string.IsNullOrWhiteSpace(mutation.DueDate) ? string.Empty : " | planning: " + mutation.DueDate;
            switch (mutation.Action)
            {
                case "Contactnotitie" when mutation.Category.Contains("klacht", StringComparison.OrdinalIgnoreCase):
                    CustomerStatusText.Text = "Klacht open";
                    stateLines.Add("KLACHT      " + mutation.Details + due);
                    break;
                case "Abonnement opzeggen":
                    MobileStatusText.Text = "Opzegging gepland";
                    FixedStatusText.Text = "Opzegging gepland";
                    CustomerStatusText.Text = "Opzegging in behandeling";
                    stateLines.Add("OPZEGGING  " + mutation.Details + due);
                    break;
                case "Abonnement wijzigen":
                    MobileStatusText.Text = "Wijziging gepland";
                    stateLines.Add("WIJZIGING   " + mutation.Details + due);
                    break;
                case "Limited offer":
                    stateLines.Add("BESTELLING  " + mutation.Details + due);
                    break;
                case "Toestel-omruil":
                    MobileStatusText.Text = "Omruil in behandeling";
                    stateLines.Add("OMRUIL      " + mutation.Details + due);
                    break;
                case "Klacht escaleren":
                    CustomerStatusText.Text = "Escalatie actief";
                    stateLines.Add("ESCALATIE   " + mutation.Details + due);
                    break;
                case "Factuur betwisten":
                    CustomerStatusText.Text = "Factuurbetwisting open";
                    stateLines.Add("FACTUUR     " + mutation.Details + due);
                    break;
                case "Terugbel-afspraak":
                    stateLines.Add("TERUGBEL    " + mutation.Details + due);
                    break;
                case "DPO-hold":
                    CustomerStatusText.Text = "DPO-hold actief";
                    stateLines.Add("DPO-HOLD    " + mutation.Details + due);
                    break;
            }
        }

        if (state.SubscriptionCancelled)
            stateLines.Add("ABONNEMENT  Opzegging voltooid; contract-, toestel- en sales-mutaties geblokkeerd.");

        CustomerMutationPanel.Visibility = stateLines.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        CustomerMutationText.Text = stateLines.Count == 0 ? "-" : string.Join(Environment.NewLine, stateLines.TakeLast(8));
        CustomerMutationLabel.Text = CurrentLanguage() == DataLenseLanguage.English ? "Active customer mutations" : "Actuele klantmutaties";
        LastCustomerActionText.Text = CustomerMutableStore.FormatHistoryLine(mutations[0]);
        ApplyActionAvailability(customerId);
    }

    private void ApplyActionAvailability(string? customerId)
    {
        SetActionButton(AddNoteButton, "contact_note", customerId);
        ShowInvoicesButton.IsEnabled = customerId is not null;
        ShowInvoicesButton.ToolTip = customerId is null
            ? PresetQuestion("Open eerst een klant.", "Open a customer first.")
            : null;
        UpdateSelectedInvoiceUi();
        SetActionButton(ResendInvoiceButton, "invoice_resend", customerId);
        SetActionButton(InvoiceDisputeButton, "invoice_dispute", customerId);
        SetActionButton(OfferButton, "limited_offer", customerId);
        SetActionButton(CancelSubscriptionButton, "cancel_subscription", customerId);
        SetActionButton(ChangeSubscriptionButton, "change_subscription", customerId);
        SetActionButton(DeviceExchangeButton, "device_exchange", customerId);
        SetActionButton(EscalateButton, "escalate_complaint", customerId);
        SetActionButton(CallbackButton, "schedule_callback", customerId);
        SetActionButton(DpoHoldButton, "dpo_hold", customerId);
        SetActionButton(CompleteActionButton, "complete_action", customerId);
        SetActionButton(CancelPendingActionButton, "cancel_pending_action", customerId);
    }

    private void SetActionButton(Button button, string action, string? customerId)
    {
        bool hasCustomer = customerId is not null;
        string reason = string.Empty;
        bool allowed = hasCustomer && CustomerMutableStore.CanStartAction(customerId!, action, CurrentRole(), out reason);
        button.IsEnabled = hasCustomer && allowed;
        button.ToolTip = hasCustomer
            ? (allowed ? null : reason)
            : PresetQuestion("Open eerst een klant.", "Open a customer first.");
    }

    private static bool RequiresConfirmation(string action)
    {
        return action is "cancel_subscription"
            or "change_subscription"
            or "invoice_dispute"
            or "limited_offer"
            or "device_exchange"
            or "dpo_hold"
            or "complete_action"
            or "cancel_pending_action";
    }

    private string StoredActionLabel(string action, string category)
    {
        if (action == "contact_note" && IsComplaintCategory(category))
            return "Klacht escaleren";

        if (_activeCustomerId is null || action is not ("complete_action" or "cancel_pending_action"))
            return ActionLabel(action);

        string? pending = CustomerMutableStore.PrimaryPendingAction(_activeCustomerId);
        return (action, pending) switch
        {
            ("complete_action", "dpo_hold") => "DPO-hold opgeheven",
            ("cancel_pending_action", "dpo_hold") => "DPO-hold opgeheven",
            ("complete_action", "cancel_subscription") => "Opzegging voltooid",
            ("cancel_pending_action", "cancel_subscription") => "Opzegging geannuleerd",
            ("complete_action", "change_subscription") => "Abonnementswijziging voltooid",
            ("cancel_pending_action", "change_subscription") => "Abonnementswijziging geannuleerd",
            ("complete_action", "device_exchange") => "Toestel-omruil voltooid",
            ("cancel_pending_action", "device_exchange") => "Toestel-omruil geannuleerd",
            ("complete_action", "escalate_complaint") => "Klacht opgelost",
            ("cancel_pending_action", "escalate_complaint") => "Escalatie geannuleerd",
            ("complete_action", "invoice_dispute") => "Factuurbetwisting opgelost",
            ("cancel_pending_action", "invoice_dispute") => "Factuurbetwisting geannuleerd",
            ("complete_action", "schedule_callback") => "Terugbel-afspraak voltooid",
            ("cancel_pending_action", "schedule_callback") => "Terugbel-afspraak geannuleerd",
            ("complete_action", "limited_offer") => "Limited offer voltooid",
            ("cancel_pending_action", "limited_offer") => "Limited offer geannuleerd",
            _ => ActionLabel(action)
        };
    }

    private static bool IsComplaintCategory(string category)
    {
        return category.Contains("klacht", StringComparison.OrdinalIgnoreCase)
            || category.Contains("complaint", StringComparison.OrdinalIgnoreCase);
    }

    private bool ConfirmScopedAction(string action, string category, string details, string dueDate)
    {
        string message = PresetQuestion(
            $"{ActionLabel(action)} committen voor klant {_activeCustomerId}?\n\nCategorie: {category}\nPlanning: {dueDate}\n\n{details}\n\nDeze actie wordt persistent opgeslagen in de mutable klantlaag en komt terug op de klantkaart.",
            $"Commit {ActionLabel(action)} for customer {_activeCustomerId}?\n\nCategory: {category}\nPlanning: {dueDate}\n\n{details}\n\nThis action is persisted in the mutable customer layer and will reappear on the customer card.");
        MessageBoxResult result = MessageBox.Show(
            message,
            ActionLabel(action),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        return result == MessageBoxResult.Yes;
    }

    private void SelectCategory(string category)
    {
        _scopedActionCategory = category;
        foreach (object item in ScopedActionCategoryCombo.Items)
        {
            if (item is ComboBoxItem comboBoxItem && string.Equals(comboBoxItem.Content as string, category, StringComparison.OrdinalIgnoreCase))
            {
                ScopedActionCategoryCombo.SelectedItem = comboBoxItem;
                break;
            }
        }

        ApplyCategoryButtonTheme();
    }

    private void ApplyCategoryButtonTheme()
    {
        if (CategoryQuestionButton is null)
            return;

        foreach (Button button in new[]
        {
            CategoryQuestionButton,
            CategoryComplaintButton,
            CategoryWishButton,
            CategoryActionButton,
            CategoryContractButton,
            CategoryTechnicalButton
        })
        {
            bool selected = button.Tag is string category
                && string.Equals(category, _scopedActionCategory, StringComparison.OrdinalIgnoreCase);
            button.Background = selected
                ? BrushFrom(IsLightTheme() ? "#00B8A6" : "#063F39")
                : BrushFrom(IsLightTheme() ? "#EFF5F7" : "#11252D");
            button.Foreground = selected
                ? BrushFrom(IsLightTheme() ? "#061012" : "#66FFF0")
                : BrushFrom(TextColor());
        }
    }

    private string ActionIntro(string action)
    {
        return action switch
        {
            "contact_note" => PresetQuestion("Leg een klantnotitie append-only vast. De tekst komt terug in de klanthistorie.", "Record an append-only customer note. The text returns in customer history."),
            "invoice_resend" => PresetQuestion("Verzend een factuur opnieuw naar het bekende e-mailadres uit klantcontext. Vrije invoer blijft geblokkeerd.", "Resend an invoice to the known email from customer context. Free entry remains blocked."),
            "invoice_dispute" => PresetQuestion("Open een factuurbetwisting binnen deze klantcontext. microLLEM gebruikt factuurdetail en schrijft een auditeerbare workflow.", "Open an invoice dispute inside this customer context. microLLEM uses invoice detail and writes an auditable workflow."),
            "limited_offer" => PresetQuestion("Claim een beperkte aanbieding via de write-layer. CAS voorkomt oversell.", "Claim a limited offer through the write layer. CAS prevents oversell."),
            "cancel_subscription" => PresetQuestion("Bereid opzegging voor met opzegtermijn en bevestiging. Commit schrijft contractactie + audit.", "Prepare cancellation with notice period and confirmation. Commit writes contract action + audit."),
            "change_subscription" => PresetQuestion("Bereid upgrade/downgrade voor met effectieve datum. Commit schrijft wijziging als klantmutatie.", "Prepare upgrade/downgrade with effective date. Commit writes the change as customer mutation."),
            "device_exchange" => PresetQuestion("Maak een RMA/omruil-aanvraag binnen de actieve klantcontext.", "Create an RMA/device exchange request inside the active customer context."),
            "escalate_complaint" => PresetQuestion("Escaleer een klacht naar tweedelijns zonder bulk-klantdata te delen.", "Escalate a complaint to second line without sharing bulk customer data."),
            "schedule_callback" => PresetQuestion("Plan een terugbelactie die zichtbaar blijft in de klantcontext.", "Schedule a callback that remains visible in customer context."),
            "dpo_hold" => PresetQuestion("Zet een DPO-hold met motivatie. Klantenservice-mutaties worden daarna geweigerd.", "Set a DPO hold with motivation. Customer-service mutations are refused afterwards."),
            "complete_action" => PresetQuestion("Rond de openstaande klantmutatie af. De blokkade verdwijnt of het klantrecord krijgt een definitieve status.", "Complete the open customer mutation. The block is removed or the customer receives a final status."),
            "cancel_pending_action" => PresetQuestion("Annuleer de openstaande klantmutatie met reden. De actie blijft auditeerbaar, maar blokkeert de klantkaart niet langer.", "Cancel the open customer mutation with a reason. The action remains auditable but no longer blocks the customer card."),
            _ => PresetQuestion("Klantgebonden actie.", "Customer-scoped action.")
        };
    }

    private static string ActionLabel(string action)
    {
        return action switch
        {
            "contact_note" => "Contactnotitie",
            "invoice_resend" => "Factuur opnieuw verzenden",
            "invoice_dispute" => "Factuur betwisten",
            "limited_offer" => "Limited offer",
            "cancel_subscription" => "Abonnement opzeggen",
            "change_subscription" => "Abonnement wijzigen",
            "device_exchange" => "Toestel-omruil",
            "escalate_complaint" => "Klacht escaleren",
            "schedule_callback" => "Terugbel-afspraak",
            "dpo_hold" => "DPO-hold",
            "complete_action" => "Open actie afronden",
            "cancel_pending_action" => "Open actie annuleren",
            _ => action
        };
    }

    private static string DefaultCategory(string action)
    {
        return action switch
        {
            "contact_note" => "Wens",
            "invoice_resend" => "Actie",
            "invoice_dispute" => "Klacht",
            "limited_offer" => "Actie",
            "cancel_subscription" => "Contract",
            "change_subscription" => "Contract",
            "device_exchange" => "Technisch",
            "escalate_complaint" => "Klacht",
            "schedule_callback" => "Actie",
            "dpo_hold" => "Actie",
            "complete_action" => "Actie",
            "cancel_pending_action" => "Actie",
            _ => "Actie"
        };
    }

    private static string DefaultDueDate(string action)
    {
        return string.Empty;
    }

    private string DefaultActionDetails(string action)
    {
        return action switch
        {
            "contact_note" => "Klant wil upgrade bespreken bij volgende verlenging.",
            "invoice_resend" => _selectedInvoiceRef is null
                ? "Laatste openstaande factuur opnieuw verzenden naar bekend e-mailadres."
                : $"Factuur {_selectedInvoiceRef} opnieuw verzenden naar bekend e-mailadres.",
            "invoice_dispute" => _selectedInvoiceRef is null
                ? "Klant betwist de factuur; controleer regels, afwijking en eventuele correctie/creditnota."
                : $"Klant betwist factuur {_selectedInvoiceRef}; controleer factuurregels, afwijking en eventuele correctie/creditnota.",
            "limited_offer" => "iPhone limited offer aanbieden; voorraadclaim via CAS.",
            "cancel_subscription" => "Opzegging voorbereiden per einde opzegtermijn; bevestiging genereren.",
            "change_subscription" => "Upgrade Sim-Only 10GB naar Sim-Only 20GB per volgende factuurperiode.",
            "device_exchange" => "Defect toestel gemeld; RMA-aanvraag voorbereiden na adrescontrole.",
            "escalate_complaint" => "Klant meldt herhaalde storing; escaleren naar tweedelijns support.",
            "schedule_callback" => "Klant terugbellen over abonnementswijziging.",
            "dpo_hold" => "Privacyverzoek in behandeling; mutaties door klantenservice tijdelijk blokkeren.",
            "complete_action" => CompletionDetails("Openstaande actie afgerond na controle."),
            "cancel_pending_action" => CompletionDetails("Openstaande actie geannuleerd met reden in gesprek."),
            _ => "Klantgebonden actie."
        };
    }

    private string CompletionDetails(string fallback)
    {
        if (_activeCustomerId is null)
            return fallback;

        string? pending = CustomerMutableStore.PrimaryPendingAction(_activeCustomerId);
        return pending is null
            ? fallback
            : ActionLabel(pending) + " | " + fallback;
    }

    private static string Shorten(string value, int maxLength)
    {
        string clean = string.Join(' ', (value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return clean.Length <= maxLength ? clean : clean[..maxLength] + "...";
    }

    private static string ResolveIncomingCustomerId(string from)
    {
        string digits = new((from ?? string.Empty).Where(char.IsDigit).ToArray());
        if (digits.Length == 0)
            return string.Empty;

        if (digits.Length <= 8)
            return digits.PadLeft(8, '0');

        string national = digits;
        if (national.StartsWith("31", StringComparison.Ordinal))
            national = "0" + national[2..];

        return national switch
        {
            "0612345678" => "00000008",
            "0409357913" => "00000008",
            "0201234567" => "00000009",
            "0101234567" => "00000010",
            _ => string.Empty
        };
    }

    private static string ResolveCustomerIdInput(string value)
    {
        string digits = new((value ?? string.Empty).Where(char.IsDigit).ToArray());
        return digits.Length is >= 1 and <= 12 ? digits.PadLeft(8, '0') : string.Empty;
    }

    private string FormatScopedActionPlanning()
    {
        string note = string.IsNullOrWhiteSpace(ScopedActionDueDateText.Text)
            ? string.Empty
            : ScopedActionDueDateText.Text.Trim();
        DateTime date = ParseScopedActionDate();
        string formattedDate = date.ToString("dd-MM-yyyy", CurrentCulture());
        return string.IsNullOrWhiteSpace(note) ? formattedDate : formattedDate + " " + note;
    }

    private DateTime ParseScopedActionDate()
    {
        return ScopedActionDatePicker.SelectedDate ?? DateTime.Today;
    }

    private static DateTime DefaultSelectedDate(string action)
    {
        return action == "schedule_callback" ? DateTime.Today.AddDays(1) : DateTime.Today;
    }

    private static string ReaderContextLabel(DataLenseQueryResult result)
    {
        if (IsCustomerContextIntent(result.Intent))
            return "Single customer runtime scope";
        if (result.Intent.StartsWith("customer_action:", StringComparison.Ordinal))
            return "Customer write scope";
        if (result.Intent.Contains("revenue", StringComparison.OrdinalIgnoreCase))
            return "Financial aggregate scope";
        if (!result.Allowed)
            return "No data activation";
        return "Semantic index scope";
    }

    private static bool IsCustomerContextIntent(string intent)
    {
        return string.Equals(intent, "customer_context_by_id", StringComparison.OrdinalIgnoreCase)
            || string.Equals(intent, "customer_vsec_shard_25k", StringComparison.OrdinalIgnoreCase)
            || string.Equals(intent, "microLLEM_build_index:customer_context_by_id", StringComparison.OrdinalIgnoreCase)
            || intent.EndsWith(":customer_context_by_id", StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractValue(string text, string label)
    {
        foreach (string line in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = line.Trim();
            if (!trimmed.StartsWith(label, StringComparison.OrdinalIgnoreCase))
                continue;

            return trimmed[label.Length..].Trim();
        }

        return "-";
    }

    private static string? ExtractBetween(string text, string start, string end)
    {
        int startIndex = text.IndexOf(start, StringComparison.Ordinal);
        if (startIndex < 0)
            return null;

        startIndex += start.Length;
        int endIndex = text.IndexOf(end, startIndex, StringComparison.Ordinal);
        if (endIndex < 0)
            return text[startIndex..];

        return text[startIndex..endIndex];
    }

    private static string ExtractEuro(string value)
    {
        int index = value.IndexOf("EUR ", StringComparison.OrdinalIgnoreCase);
        if (index < 0)
            return "-";

        string tail = value[index..].Trim();
        int slash = tail.IndexOf('/', StringComparison.Ordinal);
        return slash > 0 ? tail[..slash].Trim() : tail;
    }

    private static string? ExtractCustomerId(string answer)
    {
        string marker = answer.Contains("CUSTOMER CARD", StringComparison.OrdinalIgnoreCase)
            ? "CUSTOMER CARD"
            : "KLANTKAART";
        int markerIndex = answer.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (markerIndex < 0)
            return null;

        string tail = answer[markerIndex..];
        foreach (string token in tail.Split([' ', '|', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.Length == 8 && token.All(char.IsDigit))
                return token;
        }

        return null;
    }

    private static SolidColorBrush BrushFrom(string color)
    {
        return new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
    }
}
