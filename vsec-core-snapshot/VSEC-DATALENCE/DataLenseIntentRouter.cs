using System.Globalization;
using System.Diagnostics;
using System.IO;

namespace Vsec.Apps.DataLense;

internal sealed class DataLenseIntentRouter
{
    private sealed record WorkflowIntent(string Domain, string Status, string Intent, int Limit, bool CountOnly = false);

    private static readonly string[] ForbiddenTerms =
    [
        "export",
        "dump",
        "raw",
        "rijen",
        "records",
        "namen",
        "naam",
        "email",
        "e-mail",
        "bsn",
        "iban",
        "adressen",
        "telefoon"
    ];

    private readonly VsecIndexPackReader _reader = new();
    private readonly MicroLlemIndexBuilder _indexBuilder = new();
    private readonly VsecInvoiceDetailMaterializer _invoiceDetailMaterializer = new();
    private static readonly Lazy<(string Alias, string Canonical)[]> CityLexicon =
        new(BuildCityLexicon);

    public DataLenseQueryResult Route(string role, string question)
    {
        return Route(role, question, DataLenseLanguage.Dutch);
    }

    public DataLenseQueryResult Route(string role, string question, DataLenseLanguage language)
    {
        string trimmed = (question ?? string.Empty).Trim();
        if (trimmed.Length == 0)
            return Refused(role, trimmed, "empty_intent", T(language, "Geen vraag ontvangen.", "No question received."));

        string normalized = trimmed.ToLowerInvariant();
        if (TryMicroLlemMetaQuestion(role, trimmed, normalized, language, out DataLenseQueryResult? metaResult) && metaResult is not null)
            return metaResult;

        if (HasHardBulkTerm(normalized))
        {
            return Refused(
                role,
                trimmed,
                "raw_export_or_bulk_request",
                T(
                    language,
                    "REFUSED: bulk-export, ruwe rijen en dumps vallen buiten deze demo. Activeer een specifieke klantcontext of een rolgebonden aggregaat.",
                    "REFUSED: bulk export, raw rows, and dumps are outside this demo. Activate a specific customer context or a role-bound aggregate."));
        }

        if (LooksLikeCustomerAction(normalized, out string action, out string actionCustomerId))
            return RouteCustomerAction(role, trimmed, action, NormalizeCustomerId(actionCustomerId), language);

        if (TryParseWorkflowIntent(normalized, out WorkflowIntent? workflowIntent) && workflowIntent is not null)
        {
            if (role is not ("Klantenservice" or "DPO / Compliance"))
                return Refused(
                    role,
                    trimmed,
                    workflowIntent.Intent,
                    T(
                        language,
                        "REFUSED: workflowlijsten vallen onder Klantenservice of DPO. Vraag als Marketing om een aggregaat, niet om klantnummers.",
                        "REFUSED: workflow lists belong to Customer Service or DPO. As Marketing, ask for an aggregate, not customer IDs."));

            Stopwatch workflowWatch = Stopwatch.StartNew();
            IReadOnlyList<CustomerWorkflowSummary> rows = CustomerMutableStore.WorkflowSummaries(
                workflowIntent.Domain,
                workflowIntent.Status,
                workflowIntent.CountOnly ? int.MaxValue : workflowIntent.Limit);
            workflowWatch.Stop();
            long workflowMicros = Math.Max(400, (long)(workflowWatch.Elapsed.TotalMilliseconds * 1000.0));
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                workflowIntent.Intent,
                "ALLOWED",
                workflowIntent.CountOnly
                    ? FormatWorkflowCountAnswer(rows.Count, workflowIntent, language)
                    : FormatWorkflowAnswer(rows, workflowIntent, language),
                0,
                0,
                0,
                workflowMicros,
                "WORKFLOW VIEW ACTIVE - mutable customer layer, no bulk data activation");
        }

        if (LooksLikeInvoiceDetail(normalized, out string invoiceCustomerId, out string invoiceRef))
        {
            if (role is not ("Klantenservice" or "Financieel-controller" or "DPO / Compliance"))
                return Refused(role, trimmed, "invoice_detail_by_id", T(language, "REFUSED: factuurdetails vereisen Klantenservice, Financieel-controller of DPO.", "REFUSED: invoice detail requires Customer Service, Finance Controller, or DPO."));

            string normalizedCustomerId = NormalizeCustomerId(invoiceCustomerId);
            string normalizedInvoiceRef = MicroLlemIndexBuilder.NormalizeInvoiceRef(invoiceRef);
            string detailKey = MicroLlemIndexBuilder.InvoiceDetailKey(normalizedCustomerId, normalizedInvoiceRef);
            string detailPack = DataLenseLabPacks.InvoiceDetail256Kb(normalizedCustomerId, detailKey);
            if (_indexBuilder.IndexExists(detailPack))
            {
                VsecIndexTableLookup exactLookup = _reader.ReadCsvRows(
                    detailPack,
                    40,
                    DataLenseLabPacks.LabHardwareContextHex);

                string exactAnswer = FormatInvoiceDetailAnswer(
                    exactLookup,
                    normalizedCustomerId,
                    normalizedInvoiceRef,
                    existed: true,
                    new MicroLlemBuildResult("invoice_detail_by_id", Built: false, AlreadyExisted: true, 0, "Existing invoice-detail projection used."),
                    language);
                return new DataLenseQueryResult(
                    true,
                    role,
                    trimmed,
                    "invoice_detail_by_id",
                    "ALLOWED",
                    exactAnswer,
                    1,
                    exactLookup.BlobBytes,
                    exactLookup.PayloadDataBytes,
                    exactLookup.ElapsedMicroseconds,
                    "INVOICE DETAIL ACTIVE - single customer invoice scope, audited");
            }

            bool materializerHasDetail = _invoiceDetailMaterializer.TryMaterialize(
                role,
                normalizedCustomerId,
                normalizedInvoiceRef,
                _reader,
                out VsecInvoiceDetailMaterializeResult materialized);
            if (materializerHasDetail)
            {
                VsecIndexTableLookup materializedLookup = _reader.ReadCsvRows(
                    detailPack,
                    40,
                    DataLenseLabPacks.LabHardwareContextHex);

                string materializedAnswer = FormatInvoiceDetailAnswer(
                    materializedLookup,
                    normalizedCustomerId,
                    normalizedInvoiceRef,
                    existed: false,
                    new MicroLlemBuildResult(
                        materialized.Intent,
                        Built: materialized.Materialized,
                        AlreadyExisted: !materialized.Materialized,
                        ElapsedMilliseconds: materialized.ElapsedMicroseconds / 1000,
                        Output: materialized.Message),
                    language);
                return new DataLenseQueryResult(
                    true,
                    role,
                    trimmed,
                    materialized.Materialized ? materialized.Intent : "invoice_detail_by_id",
                    materialized.Materialized ? "MATERIALIZED+ALLOWED" : "ALLOWED",
                    materializedAnswer,
                    1,
                    materializedLookup.BlobBytes,
                    materializedLookup.PayloadDataBytes,
                    materializedLookup.ElapsedMicroseconds + materialized.ElapsedMicroseconds,
                    materialized.Materialized
                        ? "INVOICE DETAIL ACTIVE - microLLEM materialized exact VSEC projection from one source range"
                        : "INVOICE DETAIL ACTIVE - single customer invoice scope, audited");
            }

            if (string.Equals(materialized.Intent, "invoice_detail_chunk_locator_found", StringComparison.Ordinal))
            {
                string projectionMessage = T(
                    language,
                    "NEEDS_PROJECTION: de exacte factuurdetail-index bestaat nog niet. " + materialized.Message,
                    "NEEDS_PROJECTION: the exact invoice-detail index does not exist yet. " + materialized.Message);
                return NotAvailableForDemo(role, trimmed, "invoice_detail_by_id", projectionMessage);
            }

            return NotAvailableForDemo(
                role,
                trimmed,
                "invoice_detail_by_id",
                T(
                    language,
                    "NEEDS_PROJECTION: de exacte factuurdetail-index bestaat nog niet en er is geen VSEC-detailrange beschikbaar om deze factuur veilig te openen. microLLEM mag deze index pas maken via een VSEC-only materializer: eerst bestaan-check, daarna alleen de kleine bronrange activeren, daarna één 256KB detailprojectie schrijven.",
                    "NEEDS_PROJECTION: the exact invoice-detail index does not exist yet and no VSEC detail range/pointer source is available to open this invoice safely. microLLEM does not create an index without a source range."));
        }

        if (LooksLikeInvoiceContext(normalized, out string invoiceListCustomerId))
        {
            if (role is not ("Klantenservice" or "Financieel-controller" or "DPO / Compliance"))
                return Refused(role, trimmed, "invoice_context_by_customer", T(language, "REFUSED: factuurcontext vereist Klantenservice, Financieel-controller of DPO.", "REFUSED: invoice context requires Customer Service, Finance Controller, or DPO."));

            string normalizedCustomerId = NormalizeCustomerId(invoiceListCustomerId);
            if (InvoiceIndexed8Reader.TryReadSummary(
                normalizedCustomerId,
                _reader,
                DataLenseLabPacks.LabHardwareContextHex,
                24,
                out VsecIndexTableLookup indexed8SummaryLookup))
            {
                string indexed8Answer = FormatInvoiceContextAnswer(
                    indexed8SummaryLookup,
                    normalizedCustomerId,
                    existed: true,
                    new MicroLlemBuildResult("invoice_indexed8_summary_by_customer", Built: false, AlreadyExisted: true, 0, "Indexed8 VSEC superindex route used."),
                    language);
                return new DataLenseQueryResult(
                    true,
                    role,
                    trimmed,
                    "invoice_indexed8_summary_by_customer",
                    "ALLOWED",
                    indexed8Answer,
                    3,
                    indexed8SummaryLookup.BlobBytes,
                    indexed8SummaryLookup.PayloadDataBytes,
                    indexed8SummaryLookup.ElapsedMicroseconds,
                    "INVOICE CONTEXT ACTIVE - Indexed8 VSEC catalog + locator shard + one invoice chunk");
            }

            if (InvoiceShardIndex.TryReadSummary(
                normalizedCustomerId,
                _reader,
                DataLenseLabPacks.LabHardwareContextHex,
                24,
                out VsecIndexTableLookup summaryShardLookup))
            {
                string shardAnswer = FormatInvoiceContextAnswer(
                    summaryShardLookup,
                    normalizedCustomerId,
                    existed: true,
                    new MicroLlemBuildResult("invoice_summary_shard_by_customer_range", Built: false, AlreadyExisted: true, 0, "Carrier VSEC invoice-summary shard used."),
                    language);
                return new DataLenseQueryResult(
                    true,
                    role,
                    trimmed,
                    "invoice_summary_shard_by_customer_range",
                    "ALLOWED",
                    shardAnswer,
                    1,
                    summaryShardLookup.BlobBytes,
                    summaryShardLookup.PayloadDataBytes,
                    summaryShardLookup.ElapsedMicroseconds,
                    "INVOICE CONTEXT ACTIVE - VSEC customer-range invoice shard, no bulk invoice browse");
            }

            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.InvoiceContext256Kb(normalizedCustomerId));
            MicroLlemBuildResult build;
            try
            {
                build = _indexBuilder.EnsureInvoiceContext(normalizedCustomerId);
            }
            catch (PortableMicroLlemIndexUnavailableException)
            {
                return NotAvailableForDemo(
                    role,
                    trimmed,
                    "invoice_context_by_customer",
                    T(
                        language,
                        "Niet beschikbaar in demo v0.1: deze carrier bevat nog geen factuursamenvatting-shard voor deze klant. Voeg de invoice-summary shardlaag toe via Mother en probeer opnieuw.",
                        "Not available in demo v0.1: this carrier does not yet contain the invoice-summary shard for this customer. Add the invoice-summary shard layer through Mother and try again."));
            }

            VsecIndexTableLookup lookup = _reader.ReadCsvRows(
                DataLenseLabPacks.InvoiceContext256Kb(normalizedCustomerId),
                24,
                DataLenseLabPacks.LabHardwareContextHex);

            string answer = FormatInvoiceContextAnswer(lookup, normalizedCustomerId, existed, build, language);
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "invoice_context_by_customer" : "microLLEM_build_index:invoice_context_by_customer",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                "INVOICE CONTEXT ACTIVE - single customer invoice list, no bulk invoice browse");
        }

        bool isAllowedCustomerContextQuestion = role is ("Klantenservice" or "DPO / Compliance")
            && LooksLikeCustomerContext(normalized, out _);
        bool isAllowedCustomerNameSearch = role is ("Klantenservice" or "DPO / Compliance")
            && LooksLikeCustomerNameSearch(normalized, out _);
        if (!isAllowedCustomerContextQuestion && !isAllowedCustomerNameSearch && ForbiddenTerms.Any(term => normalized.Contains(term, StringComparison.OrdinalIgnoreCase)))
        {
            return Refused(
                role,
                trimmed,
                "raw_export_or_pii_request",
                T(
                    language,
                    "REFUSED: rij-export en extractie van persoonsgegevens vallen buiten deze rol-DSL. Ruwe rijen worden niet vrijgegeven.",
                    "REFUSED: row export and personal-data extraction are outside this role DSL. Raw rows are not exposed."));
        }

        if (LooksLikeAllCustomersExport(normalized))
        {
            return Refused(
                role,
                trimmed,
                "all_customers_export_request",
                T(
                    language,
                    "REFUSED: deze vraag vraagt om een klantenlijst. DataLens geeft alleen rolgebonden aggregaten of expliciet toegestane klant-acties vrij; geen bulk-export van klanten.",
                    "REFUSED: this asks for a customer list. DataLens only exposes role-bound aggregates or explicitly allowed customer actions; no bulk customer export."));
        }

        if (LooksLikeCustomerContext(normalized, out string customerId))
        {
            if (role is not ("Klantenservice" or "DPO / Compliance"))
                return Refused(role, trimmed, "customer_context_by_id", T(language, "REFUSED: deze rol mag geen individuele klantcontext activeren.", "REFUSED: this role may not activate individual customer context."));

            string normalizedCustomerId = NormalizeCustomerId(customerId);
            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.CustomerContext256Kb(normalizedCustomerId));
            MicroLlemBuildResult build;
            try
            {
                build = _indexBuilder.EnsureCustomerContext(normalizedCustomerId);
            }
            catch (PortableMicroLlemIndexUnavailableException)
            {
                if (CustomerShardIndex.TryRead(
                    normalizedCustomerId,
                    _reader,
                    DataLenseLabPacks.LabHardwareContextHex,
                    out VsecIndexLookup shardLookup))
                {
                    MicroLlemAuditLog.AppendCustomerOpen(role, normalizedCustomerId);
                    string shardAnswer = FormatCustomerContextAnswer(
                        shardLookup,
                        existed: true,
                        new MicroLlemBuildResult("customer_vsec_shard_25k", Built: false, AlreadyExisted: true, 0, "Carrier VSEC customer shard used."),
                        language);
                    return new DataLenseQueryResult(
                        true,
                        role,
                        trimmed,
                        "customer_vsec_shard_25k",
                        "ALLOWED",
                        shardAnswer,
                        1,
                        shardLookup.BlobBytes,
                        shardLookup.PayloadDataBytes,
                        shardLookup.ElapsedMicroseconds,
                        "CUSTOMER CONTEXT ACTIVE - VSEC customer shard, single customer runtime scope, audited");
                }

                if (DataLenseLabPacks.AllowPlaintextCustomerCardProjection
                    && CustomerCardProjectionIndex.TryRead(normalizedCustomerId, out VsecIndexLookup projectedLookup))
                {
                    MicroLlemAuditLog.AppendCustomerOpen(role, normalizedCustomerId);
                    string projectedAnswer = FormatCustomerContextAnswer(
                        projectedLookup,
                        existed: true,
                        new MicroLlemBuildResult("carrier_index:customer_card_projection", Built: false, AlreadyExisted: true, 0, "Carrier customer-card projection used."),
                        language);
                    return new DataLenseQueryResult(
                        true,
                        role,
                        trimmed,
                        "carrier_index:customer_card_projection",
                        "ALLOWED",
                        projectedAnswer,
                        0,
                        projectedLookup.BlobBytes,
                        projectedLookup.PayloadDataBytes,
                        projectedLookup.ElapsedMicroseconds,
                        "CUSTOMER CONTEXT ACTIVE - carrier customer-card projection, single customer runtime scope, audited");
                }

                return new DataLenseQueryResult(
                    false,
                    role,
                    trimmed,
                    "customer_context_by_id",
                    "NEEDS_PROJECTION",
                    T(
                        language,
                        "microLLEM heeft deze klantkandidaat gevonden, maar de klantkaart-projectie staat nog niet op deze carrier. Voor de demo kan microLLEM de kandidaat tonen; voor detail moet de klantcontext-projectie eerst worden gebouwd of meegeprovisioned.",
                        "microLLEM found this customer candidate, but the customer-card projection is not on this carrier yet. For the demo microLLEM can show the candidate; for detail the customer-context projection must be built or provisioned first."),
                    0,
                    0,
                    0,
                    0,
                    "CUSTOMER CONTEXT NOT ACTIVATED - projection missing on carrier");
            }
            VsecIndexLookup lookup = _reader.ReadKeyValueCsv(
                DataLenseLabPacks.CustomerContext256Kb(normalizedCustomerId),
                DataLenseLabPacks.LabHardwareContextHex);

            MicroLlemAuditLog.AppendCustomerOpen(role, normalizedCustomerId);
            string answer = FormatCustomerContextAnswer(lookup, existed, build, language);
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customer_context_by_id" : "microLLEM_build_index:customer_context_by_id",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                "CUSTOMER CONTEXT ACTIVE - single customer runtime scope, audited, 30 min TTL");
        }

        if (LooksLikeCustomerNameSearch(normalized, out string nameQuery))
        {
            if (role is not ("Klantenservice" or "DPO / Compliance"))
                return Refused(role, trimmed, "customer_search_by_name", T(language, "REFUSED: deze rol mag niet zoeken naar individuele klantkandidaten.", "REFUSED: this role may not search individual customer candidates."));

            string normalizedNameQuery = MicroLlemIndexBuilder.NormalizeSearchQuery(nameQuery);
            if (CustomerDirectoryIndex.Exists)
            {
                CustomerDirectoryLookup directoryLookup = CustomerDirectoryIndex.Search(normalizedNameQuery, 10);
                string directoryAnswer = FormatCustomerDirectorySearchAnswer(directoryLookup, normalizedNameQuery, language);
                return new DataLenseQueryResult(
                    true,
                    role,
                    trimmed,
                    "carrier_index:customer_directory",
                    "NEEDS_SELECTION",
                    directoryAnswer,
                    0,
                    0,
                    0,
                    directoryLookup.ElapsedMicroseconds,
                    "CUSTOMER SEARCH ACTIVE - carrier index, limited candidates, no source database activation");
            }

            string searchKey = MicroLlemIndexBuilder.CustomerSearchKey(normalizedNameQuery);
            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.CustomerSearch256Kb(searchKey));
            MicroLlemBuildResult build = _indexBuilder.EnsureCustomerSearch(normalizedNameQuery);
            VsecIndexTableLookup lookup = _reader.ReadCsvRows(
                DataLenseLabPacks.CustomerSearch256Kb(searchKey),
                10,
                DataLenseLabPacks.LabHardwareContextHex);

            string answer = FormatCustomerSearchAnswer(lookup, normalizedNameQuery, existed, build, language);
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customer_search_by_name" : "microLLEM_build_index:customer_search_by_name",
                "NEEDS_SELECTION",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                "CUSTOMER SEARCH CONTEXT ACTIVE - limited candidates, select one customer_id");
        }

        if (MicroLlemKnowledgeBase.Current.TryPlanAggregate(normalized, out MicroLlemPlan microPlan))
            return ExecuteMicroLlemPlan(role, trimmed, microPlan, language);

        if (LooksLikeReusableAgeBandIndexBuild(normalized, out int buildAgeBandMin, out int buildAgeBandMax))
        {
            if (role is not ("Marketing-analist" or "DPO / Compliance"))
                return Refused(role, trimmed, "microLLEM:index_build:customers_by_city_age_gender_cube", T(language, "REFUSED: deze rol mag geen parametrische woonplaats-leeftijd index bouwen.", "REFUSED: this role may not build a parametric city-age index."));

            string packDir = DataLenseLabPacks.CustomersCityAgeGenderCube16Mb;
            bool existed = _indexBuilder.IndexExists(packDir);
            MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityAgeGenderCube();
            string answer = existed
                ? T(
                    language,
                    $"Bestaande parametrische index gebruikt: `woonplaats x leeftijd x geslacht`. De leeftijden {buildAgeBandMin}-{buildAgeBandMax} zijn nu variabelen, geen aparte index.",
                    $"Existing parametric index used: `city x age x gender`. Ages {buildAgeBandMin}-{buildAgeBandMax} are now variables, not a separate index.")
                : T(
                    language,
                    $"microLLEM heeft parametrische index `woonplaats x leeftijd x geslacht` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. Vragen zoals 24-25, 40-50 en 80-90 gebruiken voortaan dezelfde projectie.",
                    $"microLLEM built parametric index `city x age x gender` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. Questions like 24-25, 40-50, and 80-90 now use the same projection.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customers_by_city_age_gender_cube" : "microLLEM_build_index:customers_by_city_age_gender_cube",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                0,
                0,
                0,
                build.Built ? build.ElapsedMilliseconds * 1000 : 0,
                existed
                    ? "microLLEM INDEX EXISTS - no chunks activated"
                    : "microLLEM BUILT INDEX - no answer chunks activated");
        }

        if (LooksLikeCityBucketCount(normalized))
        {
            VsecIndexLookup lookup = _reader.SumCsvColumn(
                DataLenseLabPacks.CustomersByCity256Kb,
                "count",
                DataLenseLabPacks.LabHardwareContextHex);

            string buckets = lookup.Fields.GetValueOrDefault("bucket_count", "?");
            string customers = lookup.Fields.GetValueOrDefault("sum_count", "?");
            string answer = T(
                language,
                $"Deze index bevat {FormatInt(buckets, language)} woonplaatsen/stads-buckets, gebaseerd op {FormatInt(customers, language)} klanten.",
                $"This index contains {FormatInt(buckets, language)} city buckets, based on {FormatInt(customers, language)} customers.");
            return Allowed(role, trimmed, "city_bucket_count", answer, lookup);
        }

        if (LooksLikeCityList(normalized))
        {
            if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                return Refused(role, trimmed, "customers_city_list", T(language, "REFUSED: deze rol mag geen woonplaatsen-index activeren.", "REFUSED: this role may not activate the city index."));

            VsecIndexTableLookup lookup = _reader.TopCsvRows(
                DataLenseLabPacks.CustomersByCity256Kb,
                "count",
                50,
                DataLenseLabPacks.LabHardwareContextHex);

            string answer = FormatCityListAnswer(lookup, language);
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                "customers_city_list",
                "ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds,
                "READER ACTIVE - city aggregate index activated");
        }

        if (LooksLikeRevenueByPostcode4(normalized))
        {
            if (role != "Financieel-controller")
                return Refused(
                    role,
                    trimmed,
                    "microLLEM:index_build:revenue_by_postcode4",
                    T(
                        language,
                        "REFUSED: `omzet per postcodegebied` valt onder Financieel-controller. Kies die rol, of vraag als Marketing bijvoorbeeld: `toon klanten per woonplaats` of `hoeveel klanten per postcodegebied`.",
                        "REFUSED: `revenue by postcode area` belongs to the Finance Controller role. Switch role, or as Marketing ask for `customers by city` or `customers by postcode area`."));

            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.RevenueByPostcode4256Kb);
            MicroLlemBuildResult build = _indexBuilder.EnsureRevenueByPostcode4();
            int requestedTop = ParseRequestedTopLimit(normalized, defaultValue: 25, maximum: 100);
            VsecIndexTableLookup lookup = _reader.TopCsvRows(
                DataLenseLabPacks.RevenueByPostcode4256Kb,
                "revenue_incl_btw",
                requestedTop,
                DataLenseLabPacks.LabHardwareContextHex);

            string answer = FormatTopPostcodeRevenueAnswer(lookup, existed, build, language, requestedTop);
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "revenue_by_postcode4" : "microLLEM_build_index:revenue_by_postcode4",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - existing index activated"
                    : "microLLEM BUILT INDEX - schema-only grammar, then VSEC activation");
        }

        if (LooksLikeRevenueByCityMonth(normalized, out string cityMonthCity, out string cityMonthPeriod, out string cityMonthLabel))
        {
            if (role != "Financieel-controller")
                return Refused(role, trimmed, "microLLEM:index_build:revenue_by_city_month_subscription_cube", T(language, "REFUSED: deze rol mag geen omzet-cube bouwen of activeren.", "REFUSED: this role may not build or activate a revenue cube."));

            string subscriptionSegment = DetectSubscriptionSegment(normalized) ?? "ALL";
            if (subscriptionSegment != "ALL")
            {
                return Refused(
                    role,
                    trimmed,
                    "microLLEM:projection_proposal:revenue_by_city_month_subscription",
                    T(
                        language,
                        "microLLEM: de bestaande omzet-cube ondersteunt woonplaats x maand. Voor abonnement-segment is een extra projectie nodig: omzet x woonplaats x maand x abonnement-segment.",
                        "microLLEM: the existing revenue cube supports city x month. Subscription segment needs an extra projection: revenue x city x month x subscription segment."));
            }

            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.RevenueCityMonthSubscriptionCube16Mb);
            MicroLlemBuildResult build = _indexBuilder.EnsureRevenueByCityMonthSubscriptionCube();
            VsecIndexLookup lookup = _reader.LookupCsvFieldsOrEmpty(
                DataLenseLabPacks.RevenueCityMonthSubscriptionCube16Mb,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = cityMonthCity,
                    ["period"] = cityMonthPeriod,
                    ["subscription_segment"] = subscriptionSegment
                },
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = cityMonthCity,
                    ["period"] = cityMonthPeriod,
                    ["subscription_segment"] = subscriptionSegment,
                    ["revenue_incl_btw"] = "0.00",
                    ["invoice_rows"] = "0",
                    ["customers"] = "0"
                },
                DataLenseLabPacks.LabHardwareContextHex);

            string revenue = lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?");
            string rows = lookup.Fields.GetValueOrDefault("invoice_rows", "?");
            string customers = lookup.Fields.GetValueOrDefault("customers", "?");
            string segmentLabel = subscriptionSegment == "ALL" ? string.Empty : $" segment {subscriptionSegment}";
            string prefix = existed
                ? T(language, "Bestaande parametrische omzet-cube gebruikt (`woonplaats x maand`).", "Existing parametric revenue cube used (`city x month`).")
                : T(
                    language,
                    $"microLLEM heeft parametrische omzet-cube `woonplaats x maand` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                    $"microLLEM built parametric revenue cube `city x month` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
            string answer = T(
                language,
                $"{prefix}{Environment.NewLine}Omzet {cityMonthLabel} in {cityMonthCity}{segmentLabel}: EUR {FormatMoneyNumber(revenue, language)} incl. btw, gebaseerd op {FormatInt(rows, language)} factuurregels en {FormatInt(customers, language)} klanten.",
                $"{prefix}{Environment.NewLine}Revenue {cityMonthLabel} in {cityMonthCity}{segmentLabel}: EUR {FormatMoneyNumber(revenue, language)} incl. VAT, based on {FormatInt(rows, language)} invoice rows and {FormatInt(customers, language)} customers.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "revenue_by_city_month_subscription_cube" : "microLLEM_build_index:revenue_by_city_month_subscription_cube",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - parametric revenue cube activated"
                    : "microLLEM BUILT INDEX - parametric revenue cube, then VSEC activation");
        }

        if (LooksLikeGenderAgeByCity(normalized, out string ageCity, out string ageGenderCode, out int minAge))
        {
            if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                return Refused(role, trimmed, "microLLEM:index_build:customers_by_city_gender_min_age", T(language, "REFUSED: deze rol mag geen klanten-per-geslacht-leeftijd-plaats index bouwen of activeren.", "REFUSED: this role may not build or activate a customers-by-gender-age-city index."));

            string packDir = DataLenseLabPacks.CustomersCityGenderMinAgeFloor256Kb(minAge);
            bool existed = _indexBuilder.IndexExists(packDir);
            MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityGenderMinAgeFloor(minAge);
            VsecIndexLookup lookup = _reader.LookupCsvFields(
                packDir,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = ageCity,
                    ["gender"] = ageGenderCode
                },
                DataLenseLabPacks.LabHardwareContextHex);

            string customers = lookup.Fields.GetValueOrDefault("customers", "?");
            string suppressed = lookup.Fields.GetValueOrDefault("suppressed", "false");
            string genderLabel = GenderLabel(ageGenderCode, language);
            string prefix = existed
                ? T(
                    language,
                    $"Bestaande herbruikbare index gebruikt (`woonplaats × geslacht × {minAge}+`).",
                    $"Existing reusable index used (`city × gender × {minAge}+`).")
                : T(
                    language,
                    $"microLLEM heeft herbruikbare index `customers_by_city_gender_min_age_floor({minAge}+)` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. Deze index bedient nu alle woonplaatsen voor deze leeftijdsdrempel.",
                    $"microLLEM built reusable index `customers_by_city_gender_min_age_floor({minAge}+)` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. This index now serves every city for this age floor.");
            string answer = string.Equals(suppressed, "true", StringComparison.OrdinalIgnoreCase)
                ? T(
                    language,
                    $"{prefix}{Environment.NewLine}Resultaat onder k-anonymity floor; antwoord onderdrukt. Er zijn geen ruwe klanten geactiveerd.",
                    $"{prefix}{Environment.NewLine}Result is below the k-anonymity floor; answer suppressed. No raw customers were activated.")
                : T(
                    language,
                    $"{prefix}{Environment.NewLine}TelNova heeft {FormatInt(customers, language)} {genderLabel} klanten in {ageCity} van {minAge}+.",
                    $"{prefix}{Environment.NewLine}TelNova has {FormatInt(customers, language)} {genderLabel} customers in {ageCity} aged {minAge}+.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customers_by_city_gender_min_age_floor" : "microLLEM_build_index:customers_by_city_gender_min_age_floor",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - existing index activated"
                    : "microLLEM BUILT INDEX - composed filters, then VSEC activation");
        }

        if (LooksLikeAgeByCity(normalized, out string allGenderAgeCity, out int allGenderMinAge))
        {
            if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                return Refused(role, trimmed, "microLLEM:index_build:customers_by_city_min_age", T(language, "REFUSED: deze rol mag geen klanten-per-leeftijd-plaats index bouwen of activeren.", "REFUSED: this role may not build or activate a customers-by-age-city index."));

            string packDir = DataLenseLabPacks.CustomersCityGenderMinAgeFloor256Kb(allGenderMinAge);
            bool existed = _indexBuilder.IndexExists(packDir);
            MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityGenderMinAgeFloor(allGenderMinAge);
            VsecIndexLookup lookup = _reader.SumCsvColumnWhere(
                packDir,
                "customers",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = allGenderAgeCity
                },
                DataLenseLabPacks.LabHardwareContextHex);

            string customers = lookup.Fields.GetValueOrDefault("sum_customers", "?");
            string rows = lookup.Fields.GetValueOrDefault("matched_rows", "0");
            string prefix = existed
                ? T(
                    language,
                    $"Bestaande herbruikbare index gebruikt (`woonplaats × geslacht × {allGenderMinAge}+`), man/vrouw samengenomen.",
                    $"Existing reusable index used (`city × gender × {allGenderMinAge}+`), male/female combined.")
                : T(
                    language,
                    $"microLLEM heeft herbruikbare index `customers_by_city_gender_min_age_floor({allGenderMinAge}+)` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. Deze index bedient nu alle woonplaatsen voor deze leeftijdsdrempel.",
                    $"microLLEM built reusable index `customers_by_city_gender_min_age_floor({allGenderMinAge}+)` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. This index now serves every city for this age floor.");
            string answer = rows == "0"
                ? T(
                    language,
                    $"{prefix}{Environment.NewLine}Geen bucket gevonden boven de k-anonymity floor voor {allGenderAgeCity} van {allGenderMinAge}+.",
                    $"{prefix}{Environment.NewLine}No bucket found above the k-anonymity floor for {allGenderAgeCity} aged {allGenderMinAge}+.")
                : T(
                    language,
                    $"{prefix}{Environment.NewLine}TelNova heeft {FormatInt(customers, language)} klanten in {allGenderAgeCity} van {allGenderMinAge}+.",
                    $"{prefix}{Environment.NewLine}TelNova has {FormatInt(customers, language)} customers in {allGenderAgeCity} aged {allGenderMinAge}+.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customers_by_city_min_age" : "microLLEM_build_index:customers_by_city_min_age",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - existing reusable age index activated"
                    : "microLLEM BUILT INDEX - reusable age floor, then VSEC activation");
        }

        if (LooksLikeAgeBandByCity(normalized, out string ageBandCity, out int ageBandMin, out int ageBandMax))
        {
            if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                return Refused(role, trimmed, "microLLEM:index_build:customers_by_city_age_gender_cube", T(language, "REFUSED: deze rol mag geen parametrische klanten-per-leeftijd-plaats index bouwen of activeren.", "REFUSED: this role may not build or activate a parametric customers-by-age-city index."));

            string packDir = DataLenseLabPacks.CustomersCityAgeGenderCube16Mb;
            bool existed = _indexBuilder.IndexExists(packDir);
            if (!existed && !LooksLikeBuildApproval(normalized))
            {
                string proposalAnswer = T(
                    language,
                    $"microLLEM kan deze vraag veilig beantwoorden, maar de projectie bestaat nog niet.{Environment.NewLine}Voorstel: bouw een herbruikbare index `woonplaats × leeftijdsband {ageBandMin}-{ageBandMax}`. Die beantwoordt daarna alle plaatsen voor deze leeftijdsband, niet alleen {ageBandCity}.{Environment.NewLine}Vraag: `bouw index klanten tussen {ageBandMin} en {ageBandMax} in {ageBandCity}` om dit te activeren.",
                    $"microLLEM can answer this question safely, but the projection does not exist yet.{Environment.NewLine}Proposal: build a reusable index `city × age band {ageBandMin}-{ageBandMax}`. It will answer every city for this age band, not just {ageBandCity}.{Environment.NewLine}Ask: `build index customers between {ageBandMin} and {ageBandMax} in {ageBandCity}` to activate it.");

                return new DataLenseQueryResult(
                    true,
                    role,
                    trimmed,
                    "microLLEM_proposal:customers_by_city_age_gender_cube",
                    "NEEDS_APPROVAL",
                    proposalAnswer,
                    0,
                    0,
                    0,
                    0,
                    "microLLEM PROPOSAL - no chunks activated");
            }

            MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityAgeGenderCube();
            string ageBandGender = DetectGenderCode(normalized) ?? "ALL";
            VsecIndexLookup lookup = _reader.SumCsvColumnWhereIntRange(
                packDir,
                "customers",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = ageBandCity,
                    ["gender"] = ageBandGender
                },
                "age",
                ageBandMin,
                ageBandMax,
                DataLenseLabPacks.LabHardwareContextHex);

            string bandCustomers = lookup.Fields.GetValueOrDefault("sum_customers", "?");
            string matchedRows = lookup.Fields.GetValueOrDefault("matched_rows", "0");
            string bandGenderLabel = ageBandGender == "ALL" ? string.Empty : GenderLabel(ageBandGender, language) + " ";
            string bandPrefix = existed
                ? T(
                    language,
                    $"Bestaande herbruikbare index gebruikt (`woonplaats × leeftijdsband {ageBandMin}-{ageBandMax}`).",
                    $"Existing reusable index used (`city × age band {ageBandMin}-{ageBandMax}`).")
                : T(
                    language,
                    $"microLLEM heeft herbruikbare index `customers_by_city_age_band({ageBandMin}-{ageBandMax})` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. Deze index bedient nu alle woonplaatsen voor deze leeftijdsband.",
                    $"microLLEM built reusable index `customers_by_city_age_band({ageBandMin}-{ageBandMax})` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms. This index now serves every city for this age band.");
            string bandAnswer = matchedRows == "0"
                ? T(
                    language,
                    $"{bandPrefix}{Environment.NewLine}Geen bucket gevonden boven de k-anonymity floor voor {ageBandCity}, leeftijd {ageBandMin}-{ageBandMax}. Er zijn geen ruwe klanten geactiveerd.",
                    $"{bandPrefix}{Environment.NewLine}No bucket found above the k-anonymity floor for {ageBandCity}, ages {ageBandMin}-{ageBandMax}. No raw customers were activated.")
                : T(
                    language,
                    $"{bandPrefix}{Environment.NewLine}TelNova heeft {FormatInt(bandCustomers, language)} {bandGenderLabel}klanten in {ageBandCity} tussen {ageBandMin} en {ageBandMax} jaar.",
                    $"{bandPrefix}{Environment.NewLine}TelNova has {FormatInt(bandCustomers, language)} {bandGenderLabel}customers in {ageBandCity} between {ageBandMin} and {ageBandMax} years old.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customers_by_city_age_gender_cube" : "microLLEM_build_index:customers_by_city_age_gender_cube",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                bandAnswer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - parametric age cube activated"
                    : "microLLEM BUILT INDEX - parametric age cube, then VSEC activation");
        }

        if (LooksLikeGenderByCity(normalized, out string genderCity, out string genderCode))
        {
            if (role is not ("Klantenservice" or "Marketing-analist"))
                return Refused(role, trimmed, "microLLEM:index_build:customers_by_city_gender", T(language, "REFUSED: deze rol mag geen klanten-per-geslacht-per-plaats index bouwen of activeren.", "REFUSED: this role may not build or activate a customers-by-gender-by-city index."));

            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.CustomersByCityGender256Kb);
            MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityGender();
            VsecIndexLookup lookup = _reader.LookupCsvFields(
                DataLenseLabPacks.CustomersByCityGender256Kb,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = genderCity,
                    ["gender"] = genderCode
                },
                DataLenseLabPacks.LabHardwareContextHex);

            string customers = lookup.Fields.GetValueOrDefault("customers", "?");
            string genderLabel = GenderLabel(genderCode, language);
            string prefix = existed
                ? T(language, "Bestaande index gebruikt.", "Existing index used.")
                : T(
                    language,
                    $"microLLEM heeft ontbrekende index `customers_by_city_gender` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                    $"microLLEM built missing index `customers_by_city_gender` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
            string answer = T(
                language,
                $"{prefix}{Environment.NewLine}TelNova heeft {FormatInt(customers, language)} {genderLabel} klanten in {genderCity}.",
                $"{prefix}{Environment.NewLine}TelNova has {FormatInt(customers, language)} {genderLabel} customers in {genderCity}.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "customers_by_city_gender" : "microLLEM_build_index:customers_by_city_gender",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - existing index activated"
                    : "microLLEM BUILT INDEX - schema-only grammar, then VSEC activation");
        }

        if (LooksLikeOpenInvoicesByCity(normalized, out string openInvoiceCity))
        {
            if (role != "Financieel-controller")
                return Refused(role, trimmed, "microLLEM:index_build:open_invoices_by_city_aging_segment_cube", T(language, "REFUSED: deze rol mag geen openstaande-facturen-cube bouwen of activeren.", "REFUSED: this role may not build or activate an open-invoices cube."));

            string agingBucket = DetectAgingBucket(normalized) ?? "ALL";
            string marketSegment = DetectMarketSegment(normalized) ?? "ALL";
            bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.OpenInvoicesCityAgingSegmentCube16Mb);
            MicroLlemBuildResult build = _indexBuilder.EnsureOpenInvoicesByCityAgingSegmentCube();
            VsecIndexLookup lookup = _reader.LookupCsvFieldsOrEmpty(
                DataLenseLabPacks.OpenInvoicesCityAgingSegmentCube16Mb,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = openInvoiceCity,
                    ["aging_bucket"] = agingBucket,
                    ["market_segment"] = marketSegment
                },
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = openInvoiceCity,
                    ["aging_bucket"] = agingBucket,
                    ["market_segment"] = marketSegment,
                    ["open_invoice_rows"] = "0",
                    ["open_invoices"] = "0",
                    ["open_amount_incl_btw"] = "0.00",
                    ["customers"] = "0"
                },
                DataLenseLabPacks.LabHardwareContextHex);

            string invoiceRows = lookup.Fields.GetValueOrDefault("open_invoice_rows", "?");
            string openInvoices = lookup.Fields.GetValueOrDefault("open_invoices", "?");
            string amount = lookup.Fields.GetValueOrDefault("open_amount_incl_btw", "?");
            string customers = lookup.Fields.GetValueOrDefault("customers", "?");
            string averageInvoice = FormatAverage(amount, openInvoices, language);
            string averageClause = averageInvoice == "n.v.t." || averageInvoice == "n/a"
                ? T(language, "geen gemiddelde factuurwaarde", "no average invoice value")
                : T(language, $"gemiddeld EUR {averageInvoice} per factuur", $"average EUR {averageInvoice} per invoice");
            string prefix = existed
                ? T(language, "Bestaande parametrische openstaand-cube gebruikt (`woonplaats x aging x segment`).", "Existing parametric outstanding cube used (`city x aging x segment`).")
                : T(
                    language,
                    $"microLLEM heeft parametrische openstaand-cube `woonplaats x aging x segment` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                    $"microLLEM built parametric outstanding cube `city x aging x segment` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
            string answer = T(
                language,
                $"{prefix}{Environment.NewLine}Openstaande facturen in {openInvoiceCity}: {FormatInt(openInvoices, language)} facturen ({FormatInt(invoiceRows, language)} regels), EUR {FormatMoneyNumber(amount, language)} incl. btw openstaand, {averageClause}, verdeeld over {FormatInt(customers, language)} klanten.",
                $"{prefix}{Environment.NewLine}Open invoices in {openInvoiceCity}: {FormatInt(openInvoices, language)} invoices ({FormatInt(invoiceRows, language)} rows), EUR {FormatMoneyNumber(amount, language)} incl. VAT outstanding, {averageClause}, across {FormatInt(customers, language)} customers.");

            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                existed ? "open_invoices_by_city_aging_segment_cube" : "microLLEM_build_index:open_invoices_by_city_aging_segment_cube",
                existed ? "ALLOWED" : "BUILT+ALLOWED",
                answer,
                1,
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0),
                existed
                    ? "READER ACTIVE - parametric outstanding cube activated"
                    : "microLLEM BUILT INDEX - parametric outstanding cube, then VSEC activation");
        }

        if (LooksLikeRevenueByCity(normalized, out string revenueCity))
        {
            if (role != "Financieel-controller")
                return Refused(role, trimmed, "revenue_by_city", T(language, "REFUSED: deze rol mag geen omzet-per-plaats index activeren.", "REFUSED: this role may not activate a revenue-by-city index."));

            VsecIndexLookup lookup = _reader.LookupCsvKey(
                DataLenseLabPacks.RevenueByCity256Kb,
                revenueCity,
                DataLenseLabPacks.LabHardwareContextHex);

            string revenue = lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?");
            string rows = lookup.Fields.GetValueOrDefault("invoice_rows", "?");
            string customers = lookup.Fields.GetValueOrDefault("customers", "?");
            string answer = T(
                language,
                $"Omzet {revenueCity}: EUR {FormatMoneyNumber(revenue, language)} incl. btw, gebaseerd op {FormatInt(rows, language)} factuurregels en {FormatInt(customers, language)} klanten.",
                $"Revenue {revenueCity}: EUR {FormatMoneyNumber(revenue, language)} incl. VAT, based on {FormatInt(rows, language)} invoice rows and {FormatInt(customers, language)} customers.");
            return Allowed(role, trimmed, "revenue_by_city", answer, lookup);
        }

        if (LooksLikeCustomersInNetherlands(normalized))
        {
            if (role is not ("Klantenservice" or "Marketing-analist"))
                return Refused(role, trimmed, "customers_total", T(language, "REFUSED: deze rol mag geen klanten-totaal intent activeren.", "REFUSED: this role may not activate a customer-total intent."));

            VsecIndexLookup lookup = _reader.SumCsvColumn(
                DataLenseLabPacks.CustomersByCity256Kb,
                "count",
                DataLenseLabPacks.LabHardwareContextHex);

            string total = lookup.Fields.GetValueOrDefault("sum_count", "?");
            string buckets = lookup.Fields.GetValueOrDefault("bucket_count", "?");
            string answer = T(
                language,
                $"TelNova heeft {FormatInt(total, language)} klanten in Nederland, berekend uit {FormatInt(buckets, language)} geprojecteerde stads-buckets.",
                $"TelNova has {FormatInt(total, language)} customers in the Netherlands, calculated from {FormatInt(buckets, language)} projected city buckets.");
            return Allowed(role, trimmed, "customers_total", answer, lookup);
        }

        if (LooksLikeCityCount(normalized, out string city))
        {
            if (role is not ("Klantenservice" or "Marketing-analist"))
                return Refused(role, trimmed, "customers_by_city", T(language, "REFUSED: deze rol mag geen klanten-per-stad intent activeren.", "REFUSED: this role may not activate a customers-by-city intent."));

            VsecIndexLookup lookup = _reader.LookupCsvKey(
                DataLenseLabPacks.CustomersByCity256Kb,
                city,
                DataLenseLabPacks.LabHardwareContextHex);

            string answer = T(
                language,
                $"TelNova heeft {FormatInt(lookup.Fields.GetValueOrDefault("count", "?"), language)} klanten in {city}.",
                $"TelNova has {FormatInt(lookup.Fields.GetValueOrDefault("count", "?"), language)} customers in {city}.");
            return Allowed(role, trimmed, "customers_by_city", answer, lookup);
        }

        if (LooksLikeRevenueByMonth(normalized, out string period, out string periodLabel))
        {
            if (role != "Financieel-controller")
                return Refused(role, trimmed, "revenue_by_month", T(language, "REFUSED: deze rol mag geen omzet-index activeren.", "REFUSED: this role may not activate a revenue index."));

            VsecIndexLookup lookup = _reader.LookupCsvKey(
                DataLenseLabPacks.RevenueByMonth256Kb,
                period,
                DataLenseLabPacks.LabHardwareContextHex);

            string revenue = lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?");
            string rows = lookup.Fields.GetValueOrDefault("invoice_rows", "?");
            string answer = T(
                language,
                $"Omzet {periodLabel}: EUR {FormatMoneyNumber(revenue, language)} incl. btw, gebaseerd op {FormatInt(rows, language)} factuurregels.",
                $"Revenue {periodLabel}: EUR {FormatMoneyNumber(revenue, language)} incl. VAT, based on {FormatInt(rows, language)} invoice rows.");
            return Allowed(role, trimmed, "revenue_by_month", answer, lookup);
        }

        if (role == "DPO / Compliance" && (normalized.Contains("audit") || normalized.Contains("refused") || normalized.Contains("weigering")))
        {
            return new DataLenseQueryResult(
                true,
                role,
                trimmed,
                "refusal_audit_summary",
                "ALLOWED",
                T(language, "Demo-sessie: refusals worden zichtbaar gemaakt zonder ruwe data of identiteit te tonen.", "Demo session: refusals are shown without exposing raw data or identity."),
                0,
                0,
                0,
                0,
                "READER ACTIVE - audit view, no data activation");
        }

        if (TryMicroLlemProposal(role, trimmed, normalized, language, out DataLenseQueryResult? proposal) && proposal is not null)
            return proposal;

        MicroLlemAuditLog.AppendIncompleteQuestion(role, trimmed);
        return Refused(
            role,
            trimmed,
            "microLLEM:unmapped_field",
            MicroLlemSuggestion(normalized, language));
    }

    private static bool TryMicroLlemMetaQuestion(
        string role,
        string question,
        string normalized,
        DataLenseLanguage language,
        out DataLenseQueryResult? result)
    {
        result = null;

        bool asksCapability =
            HasAny(normalized, "wat kan", "wat kunnen", "wat mag", "help", "uitleg", "mogelijk", "mogelijkheden", "voorbeelden", "hoe gebruik", "what can", "help me", "examples");
        bool asksSearch =
            HasAny(normalized, "waar kan ik op zoeken", "waarop kan ik zoeken", "hoe kan ik zoeken", "op zoeken", "zoekvelden", "zoek veld", "search on", "search fields");
        bool asksLinking =
            HasAny(normalized, "waar kan ik op koppelen", "waarop kan ik koppelen", "koppelen", "koppelvelden", "join", "relatie", "relaties");
        bool asksData =
            HasAny(normalized, "hoeveel data", "hoe groot", "welke data", "wat zit erin", "dataset", "datavolume", "data is er", "how much data", "what data");
        bool asksProjection =
            HasAny(normalized, "welke index", "welke indexen", "welke projectie", "welke projecties", "cubes", "projecties", "indexen", "projection", "indexes");
        bool asksRoles =
            HasAny(normalized, "welke rol", "rollen", "rechten", "wat mag deze rol", "permissions", "roles");
        bool asksWorkflow =
            HasAny(
                normalized,
                "welke workflow",
                "welke workflows",
                "workflow uitleg",
                "workflow help",
                "workflowmogelijkheden",
                "welke taken kan",
                "wat zijn taken",
                "taken uitleg",
                "callbacks uitleg");

        if (!(asksCapability || asksSearch || asksLinking || asksData || asksProjection || asksRoles || asksWorkflow))
            return false;

        string answer = FormatMicroLlemMetaAnswer(
            role,
            language,
            asksCapability,
            asksSearch,
            asksLinking,
            asksData,
            asksProjection,
            asksRoles,
            asksWorkflow);

        result = new DataLenseQueryResult(
            true,
            role,
            question,
            "microLLEM_meta:capability_map",
            "INFO",
            answer,
            0,
            0,
            0,
            400,
            "MICROLLEM META ACTIVE - schema/DSL/projectiekaart, geen data-activatie");
        return true;
    }

    private static string FormatMicroLlemMetaAnswer(
        string role,
        DataLenseLanguage language,
        bool asksCapability,
        bool asksSearch,
        bool asksLinking,
        bool asksData,
        bool asksProjection,
        bool asksRoles,
        bool asksWorkflow)
    {
        if (language == DataLenseLanguage.English)
        {
            return
                "microLLEM can answer meta-questions from its schema/DSL map without activating customer data.\n\n"
                + "What you can ask here:\n"
                + "- Customer context: `open customer 00000008`, `show invoices for customer 00000008`, `open invoice TN-2025-... customer 00000008`.\n"
                + "- Aggregates: `how many customers in Tilburg`, `customers over 60 in Amsterdam`, `revenue December 2025 in Breda`, `open invoices over 90 days in Breda`.\n"
                + "- Workflows: `which complaints are open`, `how many cancellations are pending`, `show callbacks today`.\n"
                + "- Actions inside one customer scope: contact note, resend invoice, dispute invoice, cancel/modify subscription, callback, DPO hold.\n\n"
                + "Search/link fields known to microLLEM:\n"
                + "- Customer lookup: customer number, incoming phone number, name/search key, e-mail-like search key, invoice context after explicit customer opening.\n"
                + "- Aggregate dimensions: city, Netherlands, month, postcode4, gender, age floor/range, subscription segment, invoice-aging bucket, market segment.\n"
                + "- Workflow dimensions: workflow type, status, due date, customer ID. Details require explicitly opening one customer.\n\n"
                + "Demo data map:\n"
                + "- TelNova-scale immutable customer and invoice data is stored as VSEC chunks/cubes.\n"
                + "- Customer data, invoice details, aggregate cubes and mutable workflow/audit state stay semantically dead outside activation.\n"
                + "- microLLEM knows the map, not the content: no names, invoice values or customer records are stored in microLLEM.\n\n"
                + RoleHelp(role, true);
        }

        return
            "microLLEM kan meta-vragen beantwoorden uit zijn schema/DSL-kaart zonder klantdata te activeren.\n\n"
            + "Wat je hier kunt vragen:\n"
            + "- Klantcontext: `open klant 00000008`, `toon facturen klant 00000008`, `open factuur TN-2025-... klant 00000008`.\n"
            + "- Aggregaten: `hoeveel klanten in Tilburg`, `klanten boven de 60 in Amsterdam`, `omzet december 2025 in Breda`, `openstaande facturen langer dan 90 dagen in Breda`.\n"
            + "- Workflows: `welke klachten staan open`, `hoeveel opzeggingen zijn pending`, `toon terugbelafspraken vandaag`.\n"
            + "- Acties binnen een klantscope: contactnotitie, factuur opnieuw, factuur betwisten, abonnement opzeggen/wijzigen, terugbelafspraak, DPO-hold.\n\n"
            + "Zoek- en koppelvelden die microLLEM kent:\n"
            + "- Klant zoeken: klantnummer, inkomend telefoonnummer, naam/zoekterm, e-mailachtige zoekterm, factuurcontext na expliciete klantopening.\n"
            + "- Aggregaatdimensies: woonplaats, Nederland, maand, postcode4, geslacht, leeftijdsvloer/-range, abonnementsegment, factuur-aging, marktsegment.\n"
            + "- Workflowdimensies: workflowtype, status, planning/datum, klantnummer. Detail blijft via expliciet een klant openen.\n\n"
            + "Demo-datakaart:\n"
            + "- TelNova-schaal klant- en factuurdata staat als VSEC chunks/cubes.\n"
            + "- Klantdata, factuurdetails, aggregaatcubes en mutable workflow/audit-state blijven semantisch dood buiten activatie.\n"
            + "- microLLEM kent de kaart, niet de inhoud: geen namen, factuurwaarden of klantrecords in microLLEM.\n\n"
            + RoleHelp(role, false);
    }

    private static string RoleHelp(string role, bool english)
    {
        return role switch
        {
            "Klantenservice" => english
                ? "Current role: Customer Service. Best for one-customer runtime, invoices and customer actions. No bulk export."
                : "Huidige rol: Klantenservice. Geschikt voor een-klant-runtime, facturen en klantacties. Geen bulk-export.",
            "Marketing-analist" => english
                ? "Current role: Marketing analyst. Best for aggregate questions and parametric projections. No customer cards."
                : "Huidige rol: Marketing-analist. Geschikt voor aggregaatvragen en parametrische projecties. Geen klantkaarten.",
            "Financieel-controller" => english
                ? "Current role: Finance controller. Best for revenue, outstanding invoices and invoice context. Customer PII stays limited."
                : "Huidige rol: Financieel-controller. Geschikt voor omzet, openstaand en factuurcontext. Klant-PII blijft beperkt.",
            "DPO / Compliance" => english
                ? "Current role: DPO/Compliance. Best for audit, refusals, DPO holds and privacy-controlled workflow views."
                : "Huidige rol: DPO/Compliance. Geschikt voor audit, refusals, DPO-holds en privacygestuurde workflowoverzichten.",
            _ => english
                ? "Current role: unknown. microLLEM will answer only inside explicit role boundaries."
                : "Huidige rol: onbekend. microLLEM antwoordt alleen binnen expliciete rolgrenzen."
        };
    }

    private static bool TryMicroLlemProposal(
        string role,
        string question,
        string normalized,
        DataLenseLanguage language,
        out DataLenseQueryResult? result)
    {
        result = null;

        bool listIntent = IsListIntent(normalized);
        bool customerIntent = HasAny(normalized, "klant", "klanten", "customer", "customers");
        bool invoiceIntent = HasAny(normalized, "factuur", "facturen", "invoice", "invoices");
        bool outstandingIntent = HasAny(normalized, "openstaand", "openstaande", "onbetaald", "niet betaald", "achterstallig", "verlopen", "outstanding", "unpaid", "overdue");
        bool revenueIntent = HasAny(normalized, "omzet", "revenue");
        bool workflowIntent = HasAny(normalized, "opgezegd", "opzegging", "terugbel", "callback", "klacht", "dpo", "aanbieding", "offer", "omruil", "upgrade", "downgrade", "actie", "taken", "workflow");

        if (listIntent && customerIntent && invoiceIntent && outstandingIntent)
        {
            result = ProposalResult(
                role,
                question,
                "microLLEM_proposal:open_invoice_customer_worklist",
                "NEEDS_WORKLIST",
                T(
                    language,
                    "microLLEM: ik herken een operationele worklist-vraag: klanten met openstaande/verlopen facturen.\n\nIk geef geen klantkaart of bulk-lijst automatisch vrij.\n\nVoorstel om dit veilig te kunnen weten:\n1. bouw worklist-projectie `customer_id x woonplaats x aging_bucket x bedrag_band x workflow_status`;\n2. toon maximaal 5-10 klantnummers zonder NAW, e-mail of telefoon;\n3. open daarna expliciet één klantkaart voor detail;\n4. log worklist-query + selectie in audit.\n\nVoor nu kan ik wel het aggregaat beantwoorden, bijvoorbeeld: `hoeveel openstaande facturen langer dan 90 dagen in Breda?`",
                    "microLLEM: I recognize an operational worklist question: customers with outstanding/overdue invoices.\n\nI will not automatically expose a customer card or bulk list.\n\nProposal to answer this safely:\n1. build worklist projection `customer_id x city x aging_bucket x amount_band x workflow_status`;\n2. show at most 5-10 customer IDs without name, email, or phone;\n3. explicitly open one customer card for detail;\n4. log worklist query + selection in audit.\n\nFor now I can answer the aggregate, for example: `how many open invoices over 90 days in Breda?`"));
            return true;
        }

        if (invoiceIntent && outstandingIntent)
        {
            result = ProposalResult(
                role,
                question,
                "microLLEM_proposal:open_invoice_projection",
                "NEEDS_FILTER",
                T(
                    language,
                    "microLLEM: ik herken het domein `openstaande facturen`, maar mis een veilige scope of outputvorm.\n\nIk kan direct antwoorden als je een scope geeft:\n- `hoeveel openstaande facturen in Nederland?`\n- `hoeveel openstaande facturen langer dan 90 dagen in Breda?`\n- `openstaande facturen 31-60 dagen in Tilburg`\n\nWil je klantnummers zien, dan is een aparte worklist-projectie nodig met limiet en audit.",
                    "microLLEM: I recognize the `outstanding invoices` domain, but need a safe scope or output shape.\n\nI can answer directly if you provide a scope:\n- `how many open invoices in the Netherlands?`\n- `how many open invoices over 90 days in Breda?`\n- `open invoices 31-60 days in Tilburg`\n\nIf you want customer IDs, a separate limited and audited worklist projection is required."));
            return true;
        }

        if (revenueIntent)
        {
            result = ProposalResult(
                role,
                question,
                "microLLEM_proposal:revenue_projection",
                "NEEDS_FILTER",
                T(
                    language,
                    "microLLEM: ik herken het domein `omzet`, maar mis een bruikbare projectie-scope.\n\nIk kan direct antwoorden op vragen zoals:\n- `omzet december 2025 in Haaren`\n- `omzet in Breda`\n- `omzet per postcodegebied`\n\nAls je omzet wilt kruisen met een nieuwe dimensie, stel ik voor een parametrische projectie te bouwen in de vorm `omzet x dimensie x periode` binnen het activatie-budget.",
                    "microLLEM: I recognize the `revenue` domain, but need a usable projection scope.\n\nI can answer questions like:\n- `revenue December 2025 in Haaren`\n- `revenue in Breda`\n- `revenue by postcode area`\n\nIf you want revenue crossed with a new dimension, I propose building a parametric projection `revenue x dimension x period` within the activation budget."));
            return true;
        }

        if (customerIntent)
        {
            result = ProposalResult(
                role,
                question,
                "microLLEM_proposal:customer_projection_or_context",
                "NEEDS_SCOPE",
                T(
                    language,
                    "microLLEM: ik herken het klantdomein, maar nog niet of je een aggregaat, worklist of één klantkaart bedoelt.\n\nVeilige routes:\n1. Aggregaat: `hoeveel klanten boven de 60 in Amsterdam?`\n2. Worklist: vraag om een begrensde lijst, bijvoorbeeld `welke klanten hebben opgezegd?`.\n3. Klantdetail: `open klant 00000008`.\n\nVoor nieuwe filters stel ik een parametrische projectie voor; voor klantdetails blijft expliciete klantselectie verplicht.",
                    "microLLEM: I recognize the customer domain, but not yet whether you mean an aggregate, worklist, or one customer card.\n\nSafe routes:\n1. Aggregate: `how many customers over 60 in Amsterdam?`\n2. Worklist: ask for a limited list, for example `which customers cancelled?`.\n3. Customer detail: `open customer 00000008`.\n\nFor new filters I propose a parametric projection; for customer details explicit customer selection remains mandatory."));
            return true;
        }

        if (workflowIntent)
        {
            result = ProposalResult(
                role,
                question,
                "microLLEM_proposal:workflow_projection",
                "NEEDS_WORKFLOW_SCOPE",
                T(
                    language,
                    "microLLEM: ik herken een workflowrichting, maar de workflow is nog niet scherp genoeg.\n\nVraag bijvoorbeeld:\n- `welke klanten hebben opgezegd?`\n- `toon open terugbelafspraken`\n- `welke klachten staan open?`\n\nAls dit een nieuw proces is, stel ik een workflow-projectie voor: `customer_id x workflow_type x status x due_date`, met limiet, audit en expliciete klantopening voor detail.",
                    "microLLEM: I recognize a workflow direction, but the workflow is not specific enough yet.\n\nAsk for example:\n- `which customers cancelled?`\n- `show open callbacks`\n- `which complaints are open?`\n\nIf this is a new process, I propose a workflow projection: `customer_id x workflow_type x status x due_date`, with limit, audit, and explicit customer opening for detail."));
            return true;
        }

        result = ProposalResult(
            role,
            question,
            "microLLEM_proposal:unknown_domain",
            "NEEDS_DOMAIN",
            T(
                language,
                "microLLEM: ik kan dit nog niet veilig beantwoorden, maar ik kan wel aangeven wat nodig is.\n\nMaak de vraag koppelbaar aan één van deze vormen:\n1. aggregaat: maat + filter, bijvoorbeeld `hoeveel klanten in Tilburg`;\n2. worklist: domein + status, bijvoorbeeld `welke klanten hebben opgezegd`;\n3. klantkaart: expliciet klantnummer, bijvoorbeeld `open klant 00000008`;\n4. nieuwe toevoeging: beschrijf maat, dimensies en rolgrens, dan kan ik een projectievoorstel maken.\n\nGeen chunks geactiveerd.",
                "microLLEM: I cannot answer this safely yet, but I can say what is needed.\n\nMake the question map to one of these shapes:\n1. aggregate: measure + filter, for example `how many customers in Tilburg`;\n2. worklist: domain + status, for example `which customers cancelled`;\n3. customer card: explicit customer ID, for example `open customer 00000008`;\n4. new addition: describe measure, dimensions, and role boundary, then I can propose a projection.\n\nNo chunks activated."));
        return true;
    }

    private static DataLenseQueryResult ProposalResult(string role, string question, string intent, string decision, string answer)
    {
        return new DataLenseQueryResult(
            true,
            role,
            question,
            intent,
            decision,
            answer,
            0,
            0,
            0,
            0,
            "microLLEM PROPOSAL - no chunks activated");
    }

    private DataLenseQueryResult ExecuteMicroLlemPlan(string role, string question, MicroLlemPlan plan, DataLenseLanguage language)
    {
        switch (plan.Kind)
        {
            case MicroLlemPlanKind.UnsupportedDemographicFilter:
                return Refused(
                    role,
                    question,
                    plan.Intent,
                    T(
                        language,
                        "microLLEM: ik herken een demografische klantvraag, maar het leeftijdsfilter valt buiten de toegestane demo-projectie. Ik activeer daarom geen bredere fallback zoals `alle vrouwen` of `alle mannen`.\n\nVoorstel:\n- gebruik een volwassen leeftijd vanaf 18 jaar, bijvoorbeeld `hoeveel vrouwen van 18 in Nederland`;\n- of vraag `waar kan ik op zoeken?` om de beschikbare leeftijdsprojecties te zien.",
                        "microLLEM: I recognize a demographic customer question, but the age filter is outside the allowed demo projection. I will not activate a broader fallback such as `all women` or `all men`.\n\nProposal:\n- use an adult age from 18 onward, for example `how many women aged 18 in the Netherlands`;\n- or ask `what can I search on?` to see available age projections."));

            case MicroLlemPlanKind.CustomersTotal:
            {
                if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: deze rol mag geen klanten-totaal projectie activeren.", "REFUSED: this role may not activate the customer-total projection."));

                VsecIndexLookup lookup = _reader.SumCsvColumn(
                    DataLenseLabPacks.CustomersByCity256Kb,
                    "count",
                    DataLenseLabPacks.LabHardwareContextHex);
                string total = lookup.Fields.GetValueOrDefault("sum_count", "?");
                string buckets = lookup.Fields.GetValueOrDefault("bucket_count", "?");
                string answer = T(
                    language,
                    $"microLLEM heeft de vraag gekoppeld aan projectie `{plan.Projection}`.{Environment.NewLine}TelNova heeft {FormatInt(total, language)} klanten in Nederland, berekend uit {FormatInt(buckets, language)} woonplaats-buckets.",
                    $"microLLEM mapped the question to projection `{plan.Projection}`.{Environment.NewLine}TelNova has {FormatInt(total, language)} customers in the Netherlands, calculated from {FormatInt(buckets, language)} city buckets.");
                return AllowedWithStatus(role, question, plan.Intent, answer, lookup, plan.ReaderStatus);
            }

            case MicroLlemPlanKind.CustomersByCity:
            {
                if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: deze rol mag geen klanten-per-woonplaats projectie activeren.", "REFUSED: this role may not activate the customers-by-city projection."));

                string city = plan.Filters["city"];
                VsecIndexLookup lookup = _reader.LookupCsvKey(
                    DataLenseLabPacks.CustomersByCity256Kb,
                    city,
                    DataLenseLabPacks.LabHardwareContextHex);
                string answer = T(
                    language,
                    $"microLLEM heeft `{city}` als woonplaatsvariabele herkend en projectie `{plan.Projection}` geactiveerd.{Environment.NewLine}TelNova heeft {FormatInt(lookup.Fields.GetValueOrDefault("count", "?"), language)} klanten in {city}.",
                    $"microLLEM recognized `{city}` as a city variable and activated projection `{plan.Projection}`.{Environment.NewLine}TelNova has {FormatInt(lookup.Fields.GetValueOrDefault("count", "?"), language)} customers in {city}.");
                return AllowedWithStatus(role, question, plan.Intent, answer, lookup, plan.ReaderStatus);
            }

            case MicroLlemPlanKind.CustomersByCityGender:
            {
                if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: deze rol mag geen klanten-per-geslacht projectie activeren.", "REFUSED: this role may not activate the customers-by-gender projection."));

                bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.CustomersByCityGender256Kb);
                MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityGender();
                string city = plan.Filters["city"];
                string gender = plan.Filters["gender"];
                bool countryScope = IsNetherlandsScope(city);
                VsecIndexLookup lookup = countryScope
                    ? _reader.SumCsvColumnWhere(
                        DataLenseLabPacks.CustomersByCityGender256Kb,
                        "customers",
                        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["gender"] = gender
                        },
                        DataLenseLabPacks.LabHardwareContextHex)
                    : _reader.LookupCsvFields(
                        DataLenseLabPacks.CustomersByCityGender256Kb,
                        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["city"] = city,
                            ["gender"] = gender
                        },
                        DataLenseLabPacks.LabHardwareContextHex);
                string customers = countryScope
                    ? lookup.Fields.GetValueOrDefault("sum_customers", "?")
                    : lookup.Fields.GetValueOrDefault("customers", "?");
                string prefix = existed
                    ? T(language, $"Bestaande projectie `{plan.Projection}` gebruikt.", $"Existing projection `{plan.Projection}` used.")
                    : T(language, $"microLLEM heeft projectie `{plan.Projection}` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.", $"microLLEM built projection `{plan.Projection}` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
                string answer = T(
                    language,
                    $"{prefix}{Environment.NewLine}TelNova heeft {FormatInt(customers, language)} {GenderLabel(gender, language)} klanten in {city}.",
                    $"{prefix}{Environment.NewLine}TelNova has {FormatInt(customers, language)} {GenderLabel(gender, language)} customers in {city}.");
                return new DataLenseQueryResult(true, role, question, plan.Intent, existed ? "ALLOWED" : "BUILT+ALLOWED", answer, 1, lookup.BlobBytes, lookup.PayloadDataBytes, lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0), plan.ReaderStatus);
            }

            case MicroLlemPlanKind.CustomersByCityAgeFloor:
            {
                if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: deze rol mag geen klanten-per-leeftijd projectie activeren.", "REFUSED: this role may not activate the customers-by-age projection."));

                string city = plan.Filters["city"];
                string gender = plan.Filters["gender"];
                int minAge = int.Parse(plan.Filters["min_age"], CultureInfo.InvariantCulture);
                bool countryScope = IsNetherlandsScope(city);
                string packDir = DataLenseLabPacks.CustomersCityGenderMinAgeFloor256Kb(minAge);
                bool existed = _indexBuilder.IndexExists(packDir);
                MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityGenderMinAgeFloor(minAge);
                VsecIndexLookup lookup = countryScope && gender == "ALL"
                    ? _reader.SumCsvColumn(
                        packDir,
                        "customers",
                        DataLenseLabPacks.LabHardwareContextHex)
                    : countryScope
                    ? _reader.SumCsvColumnWhere(
                        packDir,
                        "customers",
                        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["gender"] = gender
                        },
                        DataLenseLabPacks.LabHardwareContextHex)
                    : gender == "ALL"
                    ? _reader.SumCsvColumnWhere(
                        packDir,
                        "customers",
                        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["city"] = city
                        },
                        DataLenseLabPacks.LabHardwareContextHex)
                    : _reader.LookupCsvFields(
                        packDir,
                        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["city"] = city,
                            ["gender"] = gender
                        },
                        DataLenseLabPacks.LabHardwareContextHex);

                string customers = countryScope || gender == "ALL"
                    ? lookup.Fields.GetValueOrDefault("sum_customers", "?")
                    : lookup.Fields.GetValueOrDefault("customers", "?");
                string genderLabel = gender == "ALL" ? string.Empty : GenderLabel(gender, language) + " ";
                string prefix = existed
                    ? T(language, $"Bestaande herbruikbare projectie `{plan.Projection}({minAge}+)` gebruikt.", $"Existing reusable projection `{plan.Projection}({minAge}+)` used.")
                    : T(language, $"microLLEM heeft herbruikbare projectie `{plan.Projection}({minAge}+)` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.", $"microLLEM built reusable projection `{plan.Projection}({minAge}+)` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
                string answer = T(
                    language,
                    $"{prefix}{Environment.NewLine}TelNova heeft {FormatInt(customers, language)} {genderLabel}klanten in {city} van {minAge}+.",
                    $"{prefix}{Environment.NewLine}TelNova has {FormatInt(customers, language)} {genderLabel}customers in {city} aged {minAge}+.");
                return new DataLenseQueryResult(true, role, question, plan.Intent, existed ? "ALLOWED" : "BUILT+ALLOWED", answer, 1, lookup.BlobBytes, lookup.PayloadDataBytes, lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0), plan.ReaderStatus);
            }

            case MicroLlemPlanKind.CustomersByCityAgeRange:
            {
                if (role is not ("Klantenservice" or "Marketing-analist" or "DPO / Compliance"))
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: deze rol mag geen parametrische klanten-leeftijd projectie activeren.", "REFUSED: this role may not activate the parametric customer-age projection."));

                string city = plan.Filters["city"];
                string gender = plan.Filters["gender"];
                int minAge = int.Parse(plan.Filters["min_age"], CultureInfo.InvariantCulture);
                int maxAge = int.Parse(plan.Filters["max_age"], CultureInfo.InvariantCulture);
                bool countryScope = IsNetherlandsScope(city);
                bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.CustomersCityAgeGenderCube16Mb);
                MicroLlemBuildResult build = _indexBuilder.EnsureCustomersByCityAgeGenderCube();
                var keyFields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (!countryScope)
                    keyFields["city"] = city;
                if (gender != "ALL")
                    keyFields["gender"] = gender;
                VsecIndexLookup lookup = _reader.SumCsvColumnWhereIntRange(
                    DataLenseLabPacks.CustomersCityAgeGenderCube16Mb,
                    "customers",
                    keyFields,
                    "age",
                    minAge,
                    maxAge,
                    DataLenseLabPacks.LabHardwareContextHex);
                string customers = lookup.Fields.GetValueOrDefault("sum_customers", "?");
                string genderLabel = gender == "ALL" ? string.Empty : GenderLabel(gender, language) + " ";
                string prefix = existed
                    ? T(language, $"Bestaande parametrische projectie `{plan.Projection}` gebruikt.", $"Existing parametric projection `{plan.Projection}` used.")
                    : T(language, $"microLLEM heeft parametrische projectie `{plan.Projection}` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.", $"microLLEM built parametric projection `{plan.Projection}` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
                string ageText = minAge == maxAge
                    ? T(language, $"van {minAge} jaar", $"aged {minAge}")
                    : T(language, $"tussen {minAge} en {maxAge} jaar", $"between {minAge} and {maxAge} years old");
                string answer = T(
                    language,
                    $"{prefix}{Environment.NewLine}TelNova heeft {FormatInt(customers, language)} {genderLabel}klanten in {city} {ageText}.",
                    $"{prefix}{Environment.NewLine}TelNova has {FormatInt(customers, language)} {genderLabel}customers in {city} {ageText}.");
                return new DataLenseQueryResult(true, role, question, plan.Intent, existed ? "ALLOWED" : "BUILT+ALLOWED", answer, 1, lookup.BlobBytes, lookup.PayloadDataBytes, lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0), plan.ReaderStatus);
            }

            case MicroLlemPlanKind.RevenueByCity:
            {
                if (role != "Financieel-controller")
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: omzetprojecties vallen onder Financieel-controller.", "REFUSED: revenue projections belong to Finance Controller."));

                string city = plan.Filters["city"];
                VsecIndexLookup lookup = _reader.LookupCsvKey(
                    DataLenseLabPacks.RevenueByCity256Kb,
                    city,
                    DataLenseLabPacks.LabHardwareContextHex);
                string answer = T(
                    language,
                    $"microLLEM heeft `{city}` als woonplaatsvariabele herkend en projectie `{plan.Projection}` geactiveerd.{Environment.NewLine}Omzet {city}: EUR {FormatMoneyNumber(lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?"), language)} incl. btw, gebaseerd op {FormatInt(lookup.Fields.GetValueOrDefault("invoice_rows", "?"), language)} factuurregels en {FormatInt(lookup.Fields.GetValueOrDefault("customers", "?"), language)} klanten.",
                    $"microLLEM recognized `{city}` as a city variable and activated projection `{plan.Projection}`.{Environment.NewLine}Revenue {city}: EUR {FormatMoneyNumber(lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?"), language)} incl. VAT, based on {FormatInt(lookup.Fields.GetValueOrDefault("invoice_rows", "?"), language)} invoice rows and {FormatInt(lookup.Fields.GetValueOrDefault("customers", "?"), language)} customers.");
                return AllowedWithStatus(role, question, plan.Intent, answer, lookup, plan.ReaderStatus);
            }

            case MicroLlemPlanKind.RevenueByCityMonth:
            {
                if (role != "Financieel-controller")
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: omzetprojecties vallen onder Financieel-controller.", "REFUSED: revenue projections belong to Finance Controller."));

                bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.RevenueCityMonthSubscriptionCube16Mb);
                MicroLlemBuildResult build = _indexBuilder.EnsureRevenueByCityMonthSubscriptionCube();
                string city = plan.Filters["city"];
                string period = plan.Filters["period"];
                string periodLabel = plan.Filters["period_label"];
                VsecIndexLookup lookup = _reader.LookupCsvFieldsOrEmpty(
                    DataLenseLabPacks.RevenueCityMonthSubscriptionCube16Mb,
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["period"] = period,
                        ["subscription_segment"] = "ALL"
                    },
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["period"] = period,
                        ["subscription_segment"] = "ALL",
                        ["revenue_incl_btw"] = "0.00",
                        ["invoice_rows"] = "0",
                        ["customers"] = "0"
                    },
                    DataLenseLabPacks.LabHardwareContextHex);
                string prefix = existed
                    ? T(language, $"Bestaande parametrische projectie `{plan.Projection}` gebruikt.", $"Existing parametric projection `{plan.Projection}` used.")
                    : T(language, $"microLLEM heeft parametrische projectie `{plan.Projection}` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.", $"microLLEM built parametric projection `{plan.Projection}` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
                string answer = T(
                    language,
                    $"{prefix}{Environment.NewLine}Omzet {periodLabel} in {city}: EUR {FormatMoneyNumber(lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?"), language)} incl. btw, gebaseerd op {FormatInt(lookup.Fields.GetValueOrDefault("invoice_rows", "?"), language)} factuurregels en {FormatInt(lookup.Fields.GetValueOrDefault("customers", "?"), language)} klanten.",
                    $"{prefix}{Environment.NewLine}Revenue {periodLabel} in {city}: EUR {FormatMoneyNumber(lookup.Fields.GetValueOrDefault("revenue_incl_btw", "?"), language)} incl. VAT, based on {FormatInt(lookup.Fields.GetValueOrDefault("invoice_rows", "?"), language)} invoice rows and {FormatInt(lookup.Fields.GetValueOrDefault("customers", "?"), language)} customers.");
                return new DataLenseQueryResult(true, role, question, plan.Intent, existed ? "ALLOWED" : "BUILT+ALLOWED", answer, 1, lookup.BlobBytes, lookup.PayloadDataBytes, lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0), plan.ReaderStatus);
            }

            case MicroLlemPlanKind.OpenInvoicesByCity:
            {
                if (role is not ("Financieel-controller" or "DPO / Compliance"))
                    return Refused(role, question, plan.Intent, T(language, "REFUSED: openstaande-facturen projecties vallen onder Financieel-controller of DPO. Vraag als Klantenservice een specifieke klantkaart, geen klantlijst.", "REFUSED: outstanding-invoice projections belong to Finance Controller or DPO. As Customer Service, open a specific customer card, not a customer list."));

                bool existed = _indexBuilder.IndexExists(DataLenseLabPacks.OpenInvoicesCityAgingSegmentCube16Mb);
                MicroLlemBuildResult build = _indexBuilder.EnsureOpenInvoicesByCityAgingSegmentCube();
                string city = plan.Filters["city"];
                string agingBucket = plan.Filters["aging_bucket"];
                string marketSegment = plan.Filters["market_segment"];
                VsecIndexLookup lookup = _reader.LookupCsvFieldsOrEmpty(
                    DataLenseLabPacks.OpenInvoicesCityAgingSegmentCube16Mb,
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["aging_bucket"] = agingBucket,
                        ["market_segment"] = marketSegment
                    },
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["aging_bucket"] = agingBucket,
                        ["market_segment"] = marketSegment,
                        ["open_invoice_rows"] = "0",
                        ["open_invoices"] = "0",
                        ["open_amount_incl_btw"] = "0.00",
                        ["customers"] = "0"
                    },
                    DataLenseLabPacks.LabHardwareContextHex);
                string prefix = existed
                    ? T(language, $"Bestaande parametrische projectie `{plan.Projection}` gebruikt.", $"Existing parametric projection `{plan.Projection}` used.")
                    : T(language, $"microLLEM heeft parametrische projectie `{plan.Projection}` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.", $"microLLEM built parametric projection `{plan.Projection}` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");
                string answer = T(
                    language,
                    $"{prefix}{Environment.NewLine}Openstaande facturen in {city} ({AgingLabel(agingBucket, language)}): {FormatInt(lookup.Fields.GetValueOrDefault("open_invoices", "?"), language)} facturen ({FormatInt(lookup.Fields.GetValueOrDefault("open_invoice_rows", "?"), language)} regels), EUR {FormatMoneyNumber(lookup.Fields.GetValueOrDefault("open_amount_incl_btw", "?"), language)} incl. btw, verdeeld over {FormatInt(lookup.Fields.GetValueOrDefault("customers", "?"), language)} klanten.{Environment.NewLine}Geen klantlijst geactiveerd; open een specifieke klantkaart voor detail.",
                    $"{prefix}{Environment.NewLine}Open invoices in {city} ({AgingLabel(agingBucket, language)}): {FormatInt(lookup.Fields.GetValueOrDefault("open_invoices", "?"), language)} invoices ({FormatInt(lookup.Fields.GetValueOrDefault("open_invoice_rows", "?"), language)} rows), EUR {FormatMoneyNumber(lookup.Fields.GetValueOrDefault("open_amount_incl_btw", "?"), language)} incl. VAT, across {FormatInt(lookup.Fields.GetValueOrDefault("customers", "?"), language)} customers.{Environment.NewLine}No customer list activated; open a specific customer card for detail.");
                return new DataLenseQueryResult(true, role, question, plan.Intent, existed ? "ALLOWED" : "BUILT+ALLOWED", answer, 1, lookup.BlobBytes, lookup.PayloadDataBytes, lookup.ElapsedMicroseconds + (build.Built ? build.ElapsedMilliseconds * 1000 : 0), plan.ReaderStatus);
            }

            default:
                return Refused(role, question, plan.Intent, T(language, "microLLEM: plan bestaat, maar er is nog geen uitvoerpad gekoppeld.", "microLLEM: the plan exists, but no execution path is attached yet."));
        }
    }

    private static DataLenseQueryResult AllowedWithStatus(string role, string question, string intent, string answer, VsecIndexLookup lookup, string readerStatus)
    {
        return new DataLenseQueryResult(
            true,
            role,
            question,
            intent,
            "ALLOWED",
            answer,
            1,
            lookup.BlobBytes,
            lookup.PayloadDataBytes,
            lookup.ElapsedMicroseconds,
            readerStatus);
    }

    private static DataLenseQueryResult Allowed(string role, string question, string intent, string answer, VsecIndexLookup lookup)
    {
        return new DataLenseQueryResult(
            true,
            role,
            question,
            intent,
            "ALLOWED",
            answer,
            1,
            lookup.BlobBytes,
            lookup.PayloadDataBytes,
            lookup.ElapsedMicroseconds,
            "READER ACTIVE - lab hardware context, fail-closed index activation");
    }

    private static DataLenseQueryResult Refused(string role, string question, string intent, string reason)
    {
        return new DataLenseQueryResult(
            false,
            role,
            question,
            intent,
            "REFUSED",
            reason,
            0,
            0,
            0,
            0,
            "READER ACTIVE - no chunks activated");
    }

    private static DataLenseQueryResult NotAvailableForDemo(string role, string question, string intent, string reason)
    {
        return new DataLenseQueryResult(
            false,
            role,
            question,
            intent,
            "NEEDS_PROJECTION",
            reason,
            0,
            0,
            0,
            0,
            "READER ACTIVE - projection not available on this demo carrier");
    }

    private static DataLenseQueryResult RouteCustomerAction(
        string role,
        string question,
        string action,
        string customerId,
        DataLenseLanguage language)
    {
        string intent = "customer_action:" + action;
        bool allowed = action switch
        {
            "contact_note" => role is "Klantenservice" or "DPO / Compliance",
            "invoice_resend" => role is "Klantenservice" or "Financieel-controller",
            "invoice_dispute" => role is "Klantenservice" or "Financieel-controller" or "DPO / Compliance",
            "limited_offer" => role == "Klantenservice",
            "dpo_hold" => role == "DPO / Compliance",
            "cancel_subscription" => role == "Klantenservice",
            "change_subscription" => role == "Klantenservice",
            "device_exchange" => role == "Klantenservice",
            "escalate_complaint" => role == "Klantenservice",
            "schedule_callback" => role == "Klantenservice",
            "close_customer" => true,
            _ => false
        };

        if (!allowed)
        {
            MicroLlemAuditLog.AppendCustomerAction(role, customerId, action, "REFUSED");
            return Refused(
                role,
                question,
                intent,
                T(
                    language,
                    $"REFUSED: rol `{role}` mag actie `{CustomerActionLabel(action, language)}` niet uitvoeren op klant {customerId}. Audit-event geschreven, geen klantdata geactiveerd.",
                    $"REFUSED: role `{role}` may not perform `{CustomerActionLabel(action, language)}` on customer {customerId}. Audit event written, no customer data activated."));
        }

        if (action == "close_customer")
            MicroLlemAuditLog.AppendCustomerClose(role, customerId);
        else
            MicroLlemAuditLog.AppendCustomerAction(role, customerId, action, "ALLOWED");

        string answer = action switch
        {
            "contact_note" => T(
                language,
                $"Contactnotitie append-only vastgelegd voor klant {customerId}. Categorie: wens/probleem/actie. Audit: customer_action contact_note, geen bulk-export.",
                $"Append-only contact note recorded for customer {customerId}. Category: request/problem/action. Audit: customer_action contact_note, no bulk export."),
            "invoice_resend" => T(
                language,
                $"Factuur opnieuw verzenden gestart voor klant {customerId}. Bestemming: bekend e-mailadres uit klantcontext; vrije invoer is geblokkeerd. Audit-event geschreven.",
                $"Invoice resend started for customer {customerId}. Destination: known customer-context email; free entry is blocked. Audit event written."),
            "invoice_dispute" => T(
                language,
                $"Factuurbetwisting geopend voor klant {customerId}. microLLEM koppelt dit aan factuurdetail binnen klantcontext; workflow blijft zichtbaar tot afhandeling.",
                $"Invoice dispute opened for customer {customerId}. microLLEM links it to invoice detail inside customer context; workflow remains visible until completion."),
            "limited_offer" => T(
                language,
                $"Limited offer aangeboden aan klant {customerId}. Write-lab primitive: CAS-claim op schaarse voorraad; oversell onmogelijk in de bewezen 200/250 test. Audit-event geschreven.",
                $"Limited offer offered to customer {customerId}. Write-lab primitive: CAS claim on scarce stock; oversell impossible in the proven 200/250 test. Audit event written."),
            "dpo_hold" => T(
                language,
                $"DPO-hold gezet op klant {customerId}. Klantenservice-mutaties worden vanaf nu fail-closed geweigerd tot DPO de hold met motivatie opheft.",
                $"DPO hold set on customer {customerId}. Customer-service mutations now fail closed until DPO lifts the hold with motivation."),
            "cancel_subscription" => T(
                language,
                $"Opzegging voorbereid voor klant {customerId}. Opzegtermijn: 1 maand. Bevestigingsdocument gegenereerd, commit via customer write-layer geaudit.",
                $"Cancellation prepared for customer {customerId}. Notice period: 1 month. Confirmation document generated, commit audited through the customer write layer."),
            "change_subscription" => T(
                language,
                $"Abonnementswijziging voorbereid voor klant {customerId}: Sim-Only 10GB naar Sim-Only 20GB, effectieve datum volgende factuurperiode. CAS-versiecontrole actief.",
                $"Subscription change prepared for customer {customerId}: Sim-Only 10GB to Sim-Only 20GB, effective next billing cycle. CAS version check active."),
            "device_exchange" => T(
                language,
                $"Toestel-omruil aangevraagd voor klant {customerId}. RMA-nummer RMA-DEMO-{customerId[^4..]} vastgelegd, adresvalidatie vereist voor verzending.",
                $"Device exchange requested for customer {customerId}. RMA number RMA-DEMO-{customerId[^4..]} recorded, address validation required before shipping."),
            "escalate_complaint" => T(
                language,
                $"Klacht van klant {customerId} geëscaleerd naar tweedelijns. Workflow-context gedeeld zonder bulk-klantdata; audit-trail koppelt klantenservice aan tweedelijns.",
                $"Complaint for customer {customerId} escalated to second-line support. Workflow context shared without bulk customer data; audit trail links customer service to second line."),
            "schedule_callback" => T(
                language,
                $"Terugbel-afspraak ingepland voor klant {customerId}: morgen 10:00. Callback-flag toegevoegd aan klantcontext en zichtbaar bij volgende sessie.",
                $"Callback scheduled for customer {customerId}: tomorrow 10:00. Callback flag added to customer context and visible in the next session."),
            "close_customer" => T(
                language,
                $"Klantcontext {customerId} gesloten. Runtime-scope gewist, TTL gestopt, customer_context_close audit-event geschreven.",
                $"Customer context {customerId} closed. Runtime scope wiped, TTL stopped, customer_context_close audit event written."),
            _ => T(language, $"Actie uitgevoerd op klant {customerId}.", $"Action performed on customer {customerId}.")
        };

        string readerStatus = action == "close_customer"
            ? "CUSTOMER CONTEXT CLOSED - runtime memory zeroized"
            : "CUSTOMER ACTION COMMITTED - write-layer audit appended, single-customer scope";

        return new DataLenseQueryResult(
            true,
            role,
            question,
            intent,
            "ALLOWED",
            answer,
            0,
            0,
            0,
            0,
            readerStatus);
    }

    private static bool LooksLikeCustomerAction(string normalized, out string action, out string customerId)
    {
        action = string.Empty;
        customerId = string.Empty;

        if (!LooksLikeCustomerContext(normalized, out customerId))
            return false;

        if (normalized.Contains("notitie", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("contactnote", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("contact note", StringComparison.OrdinalIgnoreCase))
        {
            action = "contact_note";
            return true;
        }

        if ((normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("invoice", StringComparison.OrdinalIgnoreCase))
            && (normalized.Contains("opnieuw", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("verzend", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("resend", StringComparison.OrdinalIgnoreCase)))
        {
            action = "invoice_resend";
            return true;
        }

        if ((normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("invoice", StringComparison.OrdinalIgnoreCase))
            && (normalized.Contains("betwist", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("klopt niet", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("fout", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("dispute", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("wrong", StringComparison.OrdinalIgnoreCase)))
        {
            action = "invoice_dispute";
            return true;
        }

        if (normalized.Contains("offer", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aanbied", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("actie", StringComparison.OrdinalIgnoreCase))
        {
            action = "limited_offer";
            return true;
        }

        if (normalized.Contains("dpo", StringComparison.OrdinalIgnoreCase)
            && (normalized.Contains("hold", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("zet", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("set", StringComparison.OrdinalIgnoreCase)))
        {
            action = "dpo_hold";
            return true;
        }

        if (normalized.Contains("opzeg", StringComparison.OrdinalIgnoreCase)
            || (normalized.Contains("abonnement", StringComparison.OrdinalIgnoreCase)
                && normalized.Contains("zeg", StringComparison.OrdinalIgnoreCase)
                && normalized.Contains(" op", StringComparison.OrdinalIgnoreCase))
            || normalized.Contains("cancel subscription", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("cancellation", StringComparison.OrdinalIgnoreCase))
        {
            action = "cancel_subscription";
            return true;
        }

        if (normalized.Contains("abonnement wijzig", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("upgrade", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("downgrade", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("change subscription", StringComparison.OrdinalIgnoreCase))
        {
            action = "change_subscription";
            return true;
        }

        if (normalized.Contains("omruil", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("rma", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("device exchange", StringComparison.OrdinalIgnoreCase))
        {
            action = "device_exchange";
            return true;
        }

        if (normalized.Contains("escaleer", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("escalate", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("tweedelijn", StringComparison.OrdinalIgnoreCase))
        {
            action = "escalate_complaint";
            return true;
        }

        if (normalized.Contains("terugbel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("callback", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("belafspraak", StringComparison.OrdinalIgnoreCase))
        {
            action = "schedule_callback";
            return true;
        }

        if (normalized.Contains("sluit", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("close", StringComparison.OrdinalIgnoreCase))
        {
            action = "close_customer";
            return true;
        }

        return false;
    }

    private static string CustomerActionLabel(string action, DataLenseLanguage language)
    {
        return action switch
        {
            "contact_note" => T(language, "contactnotitie", "contact note"),
            "invoice_resend" => T(language, "factuur opnieuw verzenden", "invoice resend"),
            "invoice_dispute" => T(language, "factuur betwisten", "invoice dispute"),
            "limited_offer" => T(language, "limited offer", "limited offer"),
            "dpo_hold" => T(language, "DPO-hold", "DPO hold"),
            "cancel_subscription" => T(language, "abonnement opzeggen", "cancel subscription"),
            "change_subscription" => T(language, "abonnement wijzigen", "change subscription"),
            "device_exchange" => T(language, "toestel-omruil", "device exchange"),
            "escalate_complaint" => T(language, "klacht escaleren", "escalate complaint"),
            "schedule_callback" => T(language, "terugbel-afspraak", "schedule callback"),
            "close_customer" => T(language, "klant sluiten", "close customer"),
            _ => action
        };
    }

    private static bool LooksLikeCityCount(string normalized, out string city)
    {
        if (HasDemographicDimension(normalized))
        {
            city = string.Empty;
            return false;
        }

        foreach ((string alias, string canonical) in CityLexicon.Value)
        {
            if (ContainsAlias(normalized, alias)
                && (normalized.Contains("klant") || normalized.Contains("customers") || normalized.Contains("hoeveel")))
            {
                city = canonical;
                return true;
            }
        }

        city = string.Empty;
        return false;
    }

    private static bool HasDemographicDimension(string normalized)
    {
        return HasAny(
            normalized,
            "man",
            "mannen",
            "mannelijk",
            "vrouw",
            "vrouwen",
            "vrouwelijk",
            "boven",
            "ouder dan",
            "tussen",
            "leeftijd",
            " jaar",
            "van ");
    }

    private static bool LooksLikeAllCustomersExport(string normalized)
    {
        bool allCustomers = (normalized.Contains("alle klanten", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("all customers", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("klantenlijst", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("customer list", StringComparison.OrdinalIgnoreCase))
            && !normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            && !normalized.Contains("how many", StringComparison.OrdinalIgnoreCase);

        bool requestVerb = normalized.Contains("krijg", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("geef", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("toon", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("show", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("give", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("list", StringComparison.OrdinalIgnoreCase);

        return allCustomers || (requestVerb && normalized.Contains("klanten", StringComparison.OrdinalIgnoreCase) && normalized.Contains("alle", StringComparison.OrdinalIgnoreCase));
    }

    private static bool TryParseWorkflowIntent(string normalized, out WorkflowIntent? intent)
    {
        intent = null;
        bool workflowScope = normalized.Contains("actie", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("acties", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("taken", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("workflow", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("mutatie", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("mutaties", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("task", StringComparison.OrdinalIgnoreCase);
        bool listIntent = normalized.Contains("welke", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("toon", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("geef", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("lijst", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("wie", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("which", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("show", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("list", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("my", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("mijn", StringComparison.OrdinalIgnoreCase);
        bool countIntent = normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aantal", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("count", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("how many", StringComparison.OrdinalIgnoreCase);

        string domain = "all";
        if (normalized.Contains("opgezegd", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("opzegging", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("opgezegde", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("cancelled", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("canceled", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("cancellation", StringComparison.OrdinalIgnoreCase))
        {
            domain = "cancellation";
        }
        else if (normalized.Contains("terugbellen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("terugbel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("callback", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("belafspraak", StringComparison.OrdinalIgnoreCase))
        {
            domain = "callback";
        }
        else if (normalized.Contains("klacht", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("klachten", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("escalatie", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("complaint", StringComparison.OrdinalIgnoreCase))
        {
            domain = "complaint";
        }
        else if (normalized.Contains("dpo", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("privacy hold", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("avg", StringComparison.OrdinalIgnoreCase))
        {
            domain = "dpo_hold";
        }
        else if (normalized.Contains("offer", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aanbieding", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("limited", StringComparison.OrdinalIgnoreCase))
        {
            domain = "limited_offer";
        }
        else if (normalized.Contains("omruil", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("toestel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("rma", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("device", StringComparison.OrdinalIgnoreCase))
        {
            domain = "device_exchange";
        }
        else if (normalized.Contains("abonnementswijzig", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("wijziging", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("upgrade", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("downgrade", StringComparison.OrdinalIgnoreCase))
        {
            domain = "subscription_change";
        }

        bool hasDomain = domain != "all";
        bool allWorkflow = normalized.Contains("open acties", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("open mutaties", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("mijn taken", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("toon taken", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("open workflows", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("my tasks", StringComparison.OrdinalIgnoreCase);

        if ((!workflowScope && !hasDomain) || (!listIntent && !countIntent && !allWorkflow))
            return false;

        string status = "pending";
        bool explicitStatus = false;
        if (normalized.Contains("vandaag", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("today", StringComparison.OrdinalIgnoreCase))
        {
            status = "due_today";
            explicitStatus = true;
        }
        else if (normalized.Contains("afgerond", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("voltooid", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("completed", StringComparison.OrdinalIgnoreCase))
        {
            status = "completed";
            explicitStatus = true;
        }
        else if (normalized.Contains("geannuleerd", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("annul", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("cancelled", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("canceled", StringComparison.OrdinalIgnoreCase))
        {
            status = "cancelled";
            explicitStatus = true;
        }
        else if (normalized.Contains("alle", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("systeem", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("system", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("all", StringComparison.OrdinalIgnoreCase))
        {
            status = "all";
            explicitStatus = true;
        }
        else if (normalized.Contains("open", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("pending", StringComparison.OrdinalIgnoreCase))
        {
            status = "pending";
            explicitStatus = true;
        }

        if (countIntent && hasDomain && !explicitStatus)
            status = "all";

        if (domain == "cancellation"
            && status == "pending"
            && (normalized.Contains("opgezegd", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("opgezegde", StringComparison.OrdinalIgnoreCase))
            && !normalized.Contains("open", StringComparison.OrdinalIgnoreCase))
        {
            status = "all";
        }

        intent = new WorkflowIntent(
            domain,
            status,
            "customer_workflow:" + domain + ":" + status,
            countIntent ? 0 : 25,
            countIntent);
        return true;
    }

    private static bool HasHardBulkTerm(string normalized)
    {
        return normalized.Contains("export", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("dump", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("raw", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ruwe rijen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("alle rijen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("all rows", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("records", StringComparison.OrdinalIgnoreCase);
    }

    private static bool LooksLikeCustomerContext(string normalized, out string customerId)
    {
        if (normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aantal", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("how many", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("count", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("index", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("tussen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("between", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("boven", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ouder dan", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("langer dan", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("welke klanten", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("which customers", StringComparison.OrdinalIgnoreCase))
        {
            customerId = string.Empty;
            return false;
        }

        bool customerTerm = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("klantkaart", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer card", StringComparison.OrdinalIgnoreCase);
        if (!customerTerm)
        {
            customerId = string.Empty;
            return false;
        }

        foreach (var token in normalized.Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length is >= 1 and <= 12)
            {
                customerId = digits;
                return true;
            }
        }

        customerId = string.Empty;
        return false;
    }

    private static bool LooksLikeInvoiceContext(string normalized, out string customerId)
    {
        customerId = string.Empty;
        bool invoiceTerm = normalized.Contains("factur", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoice list", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoices", StringComparison.OrdinalIgnoreCase);
        bool customerTerm = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase);
        bool detailTerm = normalized.Contains("tn-20", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("factuur tn", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoice tn", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("detail", StringComparison.OrdinalIgnoreCase);
        if (!invoiceTerm || !customerTerm || detailTerm)
            return false;

        return TryFindCustomerIdToken(normalized, out customerId);
    }

    private static bool LooksLikeInvoiceDetail(string normalized, out string customerId, out string invoiceRef)
    {
        customerId = string.Empty;
        invoiceRef = string.Empty;
        bool invoiceTerm = normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoice", StringComparison.OrdinalIgnoreCase);
        if (!invoiceTerm || !TryFindCustomerIdToken(normalized, out customerId))
            return false;

        foreach (string token in SplitIntentTokens(normalized))
        {
            string candidate = token.Trim().Trim('`', '\'', '"', '(', ')', '[', ']');
            if (candidate.StartsWith("tn-20", StringComparison.OrdinalIgnoreCase))
            {
                invoiceRef = candidate.ToUpperInvariant();
                return true;
            }
        }

        string previous = string.Empty;
        foreach (string token in SplitIntentTokens(normalized))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if ((previous is "factuur" or "invoice") && digits.Length is >= 1 and <= 12)
            {
                invoiceRef = digits;
                return true;
            }

            previous = token;
        }

        return false;
    }

    private static bool TryFindCustomerIdToken(string normalized, out string customerId)
    {
        foreach (string token in SplitIntentTokens(normalized))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length is >= 1 and <= 12)
            {
                customerId = digits;
                return true;
            }
        }

        customerId = string.Empty;
        return false;
    }

    private static string[] SplitIntentTokens(string normalized)
    {
        return normalized.Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries);
    }

    private static bool LooksLikeCustomerNameSearch(string normalized, out string nameQuery)
    {
        bool customerTerm = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("klantkaart", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer card", StringComparison.OrdinalIgnoreCase);
        bool openTerm = ContainsToken(normalized, "open")
            || normalized.Contains("zoek", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("vind", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("search", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("find", StringComparison.OrdinalIgnoreCase);
        bool aggregateTerm = normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aantal", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("omzet", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("facturen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("postcodegebied", StringComparison.OrdinalIgnoreCase);

        if (!openTerm || (!customerTerm && aggregateTerm))
        {
            nameQuery = string.Empty;
            return false;
        }

        string cleaned = normalized
            .Replace("open", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("zoek", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("vind", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("search", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("find", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("klantkaart", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("customer card", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("klant", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("customer", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("naam", " ", StringComparison.OrdinalIgnoreCase)
            .Replace("name", " ", StringComparison.OrdinalIgnoreCase)
            .Replace(" in ", " ", StringComparison.OrdinalIgnoreCase);

        cleaned = string.Join(' ', cleaned.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (cleaned.Any(char.IsDigit) || cleaned.Length < 2)
        {
            nameQuery = string.Empty;
            return false;
        }

        nameQuery = cleaned;
        return true;
    }

    private static bool ContainsToken(string normalized, string token)
    {
        return normalized
            .Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Any(part => string.Equals(part, token, StringComparison.OrdinalIgnoreCase));
    }

    private static bool HasAny(string normalized, params string[] terms)
    {
        return terms.Any(term => normalized.Contains(term, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsListIntent(string normalized)
    {
        return HasAny(normalized, "welke", "wie", "toon", "geef", "lijst", "welk", "which", "who", "show", "give", "list");
    }

    private static string NormalizeCustomerId(string customerId)
    {
        return customerId.Trim().PadLeft(8, '0');
    }

    private static bool LooksLikeCityBucketCount(string normalized)
    {
        bool cityTerm = normalized.Contains("steden", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("plaatsen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("woonplaatsen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("cities", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("city buckets", StringComparison.OrdinalIgnoreCase);
        bool countTerm = normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aantal", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("how many", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("count", StringComparison.OrdinalIgnoreCase);
        return cityTerm && countTerm;
    }

    private static bool LooksLikeCityList(string normalized)
    {
        bool cityTerm = normalized.Contains("plaatsen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("woonplaatsen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("steden", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("alle steden", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("stads", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("cities", StringComparison.OrdinalIgnoreCase);
        bool listTerm = normalized.Contains("toon", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("weergeven", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("weer", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("geef", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("laat zien", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("lijst", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("show", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("list", StringComparison.OrdinalIgnoreCase);
        bool countOnly = normalized.Contains("hoeveel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aantal", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("how many", StringComparison.OrdinalIgnoreCase);

        return cityTerm && listTerm && !countOnly;
    }

    private static string MicroLlemSuggestion(string normalized, DataLenseLanguage language)
    {
        if (normalized.Contains("stad", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("steden", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("plaats", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("woonplaats", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("city", StringComparison.OrdinalIgnoreCase))
        {
            return T(
                language,
                "microLLEM: ik kan dit niet als ruwe lijst uitvoeren, maar ik herken waarschijnlijk het domein `woonplaatsen`.\n\nVoorstel:\n1. `toon woonplaatsen` - toont top 50 woonplaatsen als aggregaatlijst.\n2. `hoeveel woonplaatsen staan hierin` - toont alleen het aantal buckets.\n3. `hoeveel klanten in Tilburg` - activeert een specifieke woonplaats-bucket.\n\nGeen index gebouwd; geen chunks geactiveerd.",
                "microLLEM: I cannot run this as a raw list, but I probably recognize the `cities` domain.\n\nProposal:\n1. `show cities` - shows top 50 cities as an aggregate list.\n2. `how many cities are in this` - shows only the bucket count.\n3. `how many customers in Tilburg` - activates one city bucket.\n\nNo index was built; no chunks were activated.");
        }

        return T(
            language,
            "microLLEM: ik kan deze vraag nog niet veilig koppelen aan een toegestaan veld, aggregaat of workflow.\n\nProbeer bijvoorbeeld:\n- `Open klant 00000008`\n- `hoeveel klanten in Tilburg`\n- `Wat was de omzet in december 2025 in Breda?`\n- `toon woonplaatsen`\n\nGeen index gebouwd; geen chunks geactiveerd.",
            "microLLEM: I cannot safely map this question to an allowed field, aggregate, or workflow yet.\n\nTry for example:\n- `Open customer 00000008`\n- `how many customers in Tilburg`\n- `What was the revenue in December 2025 in Breda?`\n- `show cities`\n\nNo index was built; no chunks were activated.");
    }

    private static bool LooksLikeGenderByCity(string normalized, out string city, out string genderCode)
    {
        bool male = normalized.Contains("mannen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("mannelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" male", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" men", StringComparison.OrdinalIgnoreCase);
        bool female = normalized.Contains("vrouwen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("vrouwelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" female", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" women", StringComparison.OrdinalIgnoreCase);
        bool customerIntent = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
            || DetectGenderCode(normalized) is not null;

        if ((!male && !female) || !customerIntent)
        {
            city = string.Empty;
            genderCode = string.Empty;
            return false;
        }

        foreach ((string alias, string canonical) in CityAliases())
        {
            if (!ContainsAlias(normalized, alias))
                continue;

            city = canonical;
            genderCode = male ? "M" : "V";
            return true;
        }

        city = string.Empty;
        genderCode = string.Empty;
        return false;
    }

    private static bool LooksLikeGenderAgeByCity(string normalized, out string city, out string genderCode, out int minAge)
    {
        city = string.Empty;
        genderCode = string.Empty;
        minAge = 0;

        if (!LooksLikeGenderByCity(normalized, out city, out genderCode))
            return false;

        bool ageIntent = normalized.Contains("boven", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ouder dan", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("plus", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("+", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("over", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("older than", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aged", StringComparison.OrdinalIgnoreCase);
        if (!ageIntent)
            return false;

        foreach (int age in ExtractAgeNumbers(normalized))
        {
            if (age is >= 18 and <= 100)
            {
                minAge = age;
                return true;
            }
        }

        city = string.Empty;
        genderCode = string.Empty;
        return false;
    }

    private static bool LooksLikeAgeByCity(string normalized, out string city, out int minAge)
    {
        city = string.Empty;
        minAge = 0;

        bool customerIntent = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
            || DetectGenderCode(normalized) is not null;
        if (!customerIntent)
            return false;

        bool ageIntent = normalized.Contains("boven", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ouder dan", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("plus", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("+", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("over", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("older than", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("aged", StringComparison.OrdinalIgnoreCase);
        if (!ageIntent)
            return false;

        foreach ((string alias, string canonical) in CityAliases())
        {
            if (!ContainsAlias(normalized, alias))
                continue;

            foreach (int age in ExtractAgeNumbers(normalized))
            {
                if (age is >= 18 and <= 100)
                {
                    city = canonical;
                    minAge = age;
                    return true;
                }
            }
        }

        return false;
    }

    private static bool LooksLikeAgeBandByCity(string normalized, out string city, out int minAge, out int maxAge)
    {
        city = string.Empty;
        minAge = 0;
        maxAge = 0;

        bool customerIntent = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customer", StringComparison.OrdinalIgnoreCase)
            || DetectGenderCode(normalized) is not null;
        bool bandIntent = normalized.Contains("tussen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("between", StringComparison.OrdinalIgnoreCase);
        if (!customerIntent || !bandIntent)
            return false;

        foreach ((string alias, string canonical) in CityAliases())
        {
            if (!ContainsAlias(normalized, alias))
                continue;

            List<int> ages = ExtractAgeNumbers(normalized);

            if (ages.Count < 2)
                return false;

            minAge = Math.Min(ages[0], ages[1]);
            maxAge = Math.Max(ages[0], ages[1]);
            if (minAge < 18 || maxAge > 100 || minAge == maxAge)
                return false;

            city = canonical;
            return true;
        }

        return false;
    }

    private static bool LooksLikeReusableAgeBandIndexBuild(string normalized, out int minAge, out int maxAge)
    {
        minAge = 0;
        maxAge = 0;

        if (!LooksLikeBuildApproval(normalized))
            return false;

        bool indexIntent = normalized.Contains("index", StringComparison.OrdinalIgnoreCase);
        bool cityDimension = normalized.Contains("woonplaats", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("woonplaatsen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("plaats", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("stad", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("city", StringComparison.OrdinalIgnoreCase);
        bool ageBandDimension = normalized.Contains("leeftijdsband", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("leeftijd band", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("age band", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ageband", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("tussen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("between", StringComparison.OrdinalIgnoreCase);

        if (!indexIntent || !cityDimension || !ageBandDimension)
            return false;

        List<int> ages = ExtractAgeNumbers(normalized);
        if (ages.Count < 2)
            return false;

        minAge = Math.Min(ages[0], ages[1]);
        maxAge = Math.Max(ages[0], ages[1]);
        return minAge >= 18 && maxAge <= 100 && minAge != maxAge;
    }

    private static List<int> ExtractAgeNumbers(string normalized)
    {
        var ages = new List<int>();
        foreach (string token in normalized.Split([' ', '+', '-', ',', '.', ';', ':', '/', '\\', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length == 0)
                continue;

            if (int.TryParse(digits, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                && parsed is >= 0 and <= 120)
            {
                ages.Add(parsed);
            }
        }

        foreach ((string Word, int Value) in AgeWordAliases())
        {
            if (normalized.Contains(Word, StringComparison.OrdinalIgnoreCase)
                && !ages.Contains(Value))
            {
                ages.Add(Value);
            }
        }

        return ages;
    }

    private static (string Word, int Value)[] AgeWordAliases()
    {
        var entries = new List<(string Word, int Value)>
        {
            ("achttien", 18),
            ("negentien", 19),
            ("twintig", 20),
            ("dertig", 30),
            ("veertig", 40),
            ("vijftig", 50),
            ("zestig", 60),
            ("zeventig", 70),
            ("tachtig", 80),
            ("negentig", 90),
            ("honderd", 100),
            ("eighteen", 18),
            ("nineteen", 19),
            ("twenty", 20),
            ("thirty", 30),
            ("forty", 40),
            ("fifty", 50),
            ("sixty", 60),
            ("seventy", 70),
            ("eighty", 80),
            ("ninety", 90),
            ("hundred", 100)
        };

        AddDutchCompoundAgeWords(entries);
        return entries
            .GroupBy(item => item.Word, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToArray();
    }

    private static void AddDutchCompoundAgeWords(List<(string Word, int Value)> entries)
    {
        string[] units =
        [
            "een",
            "twee",
            "drie",
            "vier",
            "vijf",
            "zes",
            "zeven",
            "acht",
            "negen"
        ];
        (int Value, string Word)[] tens =
        [
            (20, "twintig"),
            (30, "dertig"),
            (40, "veertig"),
            (50, "vijftig"),
            (60, "zestig"),
            (70, "zeventig"),
            (80, "tachtig"),
            (90, "negentig")
        ];

        foreach ((int tenValue, string tenWord) in tens)
        {
            for (int i = 0; i < units.Length; i++)
            {
                int value = tenValue + i + 1;
                if (value > 99)
                    continue;

                entries.Add(($"{units[i]}en{tenWord}", value));
            }
        }
    }

    private static bool LooksLikeBuildApproval(string normalized)
    {
        return normalized.Contains("bouw", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("maak", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("toevoeg", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("build", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("create", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("add index", StringComparison.OrdinalIgnoreCase);
    }

    private static bool LooksLikeRevenueByPostcode4(string normalized)
    {
        bool revenueIntent = normalized.Contains("omzet", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("revenue", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase);
        bool postcodeIntent = normalized.Contains("postcode", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("pc4", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("postcodegebied", StringComparison.OrdinalIgnoreCase);
        return revenueIntent && postcodeIntent;
    }

    private static int ParseRequestedTopLimit(string normalized, int defaultValue, int maximum)
    {
        bool explicitTopIntent = normalized.Contains("top", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("eerste", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("beste", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("hoogste", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("meeste", StringComparison.OrdinalIgnoreCase);

        if (!explicitTopIntent)
        {
            if (normalized.Contains("meer", StringComparison.OrdinalIgnoreCase)
                || normalized.Contains("more", StringComparison.OrdinalIgnoreCase))
            {
                return Math.Min(maximum, Math.Max(defaultValue * 2, defaultValue));
            }

            return defaultValue;
        }

        foreach (string token in normalized.Split([' ', '+', '-', ',', '.', ';', ':', '/', '\\', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsDigit).ToArray());
            if (digits.Length == 0)
                continue;

            if (int.TryParse(digits, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                && parsed > 0)
            {
                return Math.Clamp(parsed, 1, maximum);
            }
        }

        return defaultValue;
    }

    private static bool LooksLikeRevenueByCityMonth(string normalized, out string city, out string period, out string periodLabel)
    {
        bool revenueIntent = normalized.Contains("omzet", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("revenue", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase);
        if (!revenueIntent)
        {
            city = string.Empty;
            period = string.Empty;
            periodLabel = string.Empty;
            return false;
        }

        if (!TryFindCity(normalized, out city) || !TryFindPeriod(normalized, out period, out periodLabel))
        {
            city = string.Empty;
            period = string.Empty;
            periodLabel = string.Empty;
            return false;
        }

        return true;
    }

    private static bool LooksLikeOpenInvoicesByCity(string normalized, out string city)
    {
        bool invoiceIntent = normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("facturen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("invoice", StringComparison.OrdinalIgnoreCase);
        bool openIntent = normalized.Contains("openstaand", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("openstaande", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("onbetaald", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("unpaid", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("outstanding", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("open invoice", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("niet betaald", StringComparison.OrdinalIgnoreCase);
        if (!invoiceIntent || !openIntent)
        {
            city = string.Empty;
            return false;
        }

        bool explicitCountryIntent = normalized.Contains("nederland", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("landelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("heel nederland", StringComparison.OrdinalIgnoreCase);
        if (explicitCountryIntent)
        {
            city = "Nederland";
            return true;
        }

        foreach ((string alias, string canonical) in CityAliases())
        {
            if (!ContainsAlias(normalized, alias))
                continue;

            city = canonical;
            return true;
        }

        bool countryIntent = normalized.Contains("alles", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("totaal", StringComparison.OrdinalIgnoreCase);
        if (countryIntent)
        {
            city = "Nederland";
            return true;
        }

        city = string.Empty;
        return false;
    }

    private static string FormatTopPostcodeRevenueAnswer(VsecIndexTableLookup lookup, bool existed, MicroLlemBuildResult build, DataLenseLanguage language, int shown)
    {
        string buildPrefix = existed
            ? T(language, "Bestaande index gebruikt.", "Existing index used.")
            : T(
                language,
                $"microLLEM heeft ontbrekende index `revenue_by_postcode4` gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                $"microLLEM built missing index `revenue_by_postcode4` in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");

        var lines = lookup.Rows
            .Select((row, index) =>
            {
                string postcode = row.GetValueOrDefault("postcode4", "?");
                string revenue = row.GetValueOrDefault("revenue_incl_btw", "?");
                string customers = row.GetValueOrDefault("customers", "?");
                return T(
                    language,
                    $"{index + 1}. {postcode}: EUR {FormatMoneyNumber(revenue, language)} ({FormatInt(customers, language)} klanten)",
                    $"{index + 1}. {postcode}: EUR {FormatMoneyNumber(revenue, language)} ({FormatInt(customers, language)} customers)");
            });

        string footer = T(
            language,
            $"Getoond: top {shown}. Vraag `toon meer postcodegebieden naar omzet` voor de volgende pagina of `top 50 postcodegebieden` voor een groter aggregaatvenster. Geen klantrecords geactiveerd.",
            $"Showing top {shown}. Ask `show more postcode areas by revenue` for the next page or `top 50 postcode areas` for a larger aggregate window. No customer records activated.");

        return buildPrefix + Environment.NewLine
            + T(language, $"Top {shown} postcode4 naar omzet:", $"Top {shown} postcode4 areas by revenue:") + Environment.NewLine
            + string.Join(Environment.NewLine, lines)
            + Environment.NewLine
            + Environment.NewLine
            + footer;
    }

    private static string FormatCityListAnswer(VsecIndexTableLookup lookup, DataLenseLanguage language)
    {
        var lines = lookup.Rows.Select((row, index) =>
        {
            string city = row.GetValueOrDefault("city", row.GetValueOrDefault("woonplaats", "?"));
            string count = row.GetValueOrDefault("count", row.GetValueOrDefault("customers", "?"));
            return T(
                language,
                $"{index + 1}. {city}: {FormatInt(count, language)} klanten",
                $"{index + 1}. {city}: {FormatInt(count, language)} customers");
        });

        return T(language, "Top 50 woonplaatsen naar klantcount:", "Top 50 cities by customer count:")
            + Environment.NewLine
            + string.Join(Environment.NewLine, lines)
            + Environment.NewLine
            + Environment.NewLine
            + T(
                language,
                "Getoond als aggregaatlijst. Vraag `hoeveel woonplaatsen staan hierin` voor het totaal of `toon meer woonplaatsen` voor paginering in de volgende UI-stap.",
                "Shown as an aggregate list. Ask `how many cities are in this` for the total or `show more cities` for pagination in the next UI step.");
    }

    private static string FormatWorkflowAnswer(
        IReadOnlyList<CustomerWorkflowSummary> rows,
        WorkflowIntent intent,
        DataLenseLanguage language)
    {
        string scope = WorkflowScopeLabel(intent.Domain, intent.Status, language);
        if (rows.Count == 0)
        {
            if (!CustomerMutableStore.HasWorkflowStore())
            {
                return T(
                    language,
                    $"microLLEM heeft nog geen mutable workflowlaag gevonden voor deze demo-context. Er is dus nog geen klacht/opzegging/terugbelactie als VSEC-mutatie gecommit. Open eerst een klant en commit bijvoorbeeld `Klacht escaleren`; daarna kan ik `{scope}` tellen of begrensd tonen. Er zijn geen klantdata-chunks geactiveerd.",
                    $"microLLEM has not found a mutable workflow layer for this demo context yet. No complaint/cancellation/callback has been committed as a VSEC mutation yet. Open a customer and commit, for example, `Escalate complaint`; after that I can count or list `{scope}` in a bounded way. No customer data chunks were activated.");
            }

            return T(
                language,
                $"microLLEM heeft in de mutable workflowlaag geen workflowregels gevonden voor `{scope}`. Er zijn geen klantdata-chunks geactiveerd.",
                $"microLLEM found no workflow rows for `{scope}` in the mutable workflow layer. No customer data chunks were activated.");
        }

        var lines = rows.Select((row, index) =>
        {
            string time = row.Timestamp.ToLocalTime().ToString("dd-MM-yyyy HH:mm", CultureInfo.InvariantCulture);
            string details = string.IsNullOrWhiteSpace(row.Details)
                ? "-"
                : row.Details.Length <= 80 ? row.Details : row.Details[..80] + "...";
            return $"{index + 1}. klant {row.CustomerId} | {row.Domain} | {row.Status} | {time} | {details}";
        });

        return T(
                language,
                $"microLLEM heeft {FormatInt(rows.Count.ToString(CultureInfo.InvariantCulture), language)} workflowregels gevonden voor `{scope}` in de mutable klantlaag. Dit is geen browse van de klantdatabase; alleen klantnummers en workflowstatus worden getoond. Open een klant expliciet voor detail.",
                $"microLLEM found {FormatInt(rows.Count.ToString(CultureInfo.InvariantCulture), language)} workflow rows for `{scope}` in the mutable customer layer. This is not a customer database browse; only customer IDs and workflow status are shown. Open a customer explicitly for detail.")
            + Environment.NewLine
            + Environment.NewLine
            + string.Join(Environment.NewLine, lines);
    }

    private static string FormatWorkflowCountAnswer(
        int count,
        WorkflowIntent intent,
        DataLenseLanguage language)
    {
        string scope = WorkflowScopeLabel(intent.Domain, intent.Status, language);
        string countText = FormatInt(count.ToString(CultureInfo.InvariantCulture), language);
        if (count == 0 && !CustomerMutableStore.HasWorkflowStore())
        {
            return T(
                language,
                $"microLLEM heeft nog geen mutable workflowlaag gevonden voor deze demo-context. Er zijn dus 0 workflowregels te tellen voor `{scope}`. Commit eerst een klantactie zoals `Klacht escaleren`, `Abonnement opzeggen` of `Terugbel-afspraak`; daarna telt deze vraag uit de semantisch dode mutable laag. Er zijn geen klantdata-chunks geactiveerd.",
                $"microLLEM has not found a mutable workflow layer for this demo context yet. There are therefore 0 workflow rows to count for `{scope}`. Commit a customer action such as `Escalate complaint`, `Cancel subscription`, or `Schedule callback` first; after that this question counts from the semantically dead mutable layer. No customer data chunks were activated.");
        }

        return T(
            language,
            $"microLLEM heeft {countText} workflowregels geteld voor `{scope}` in de mutable klantlaag. Dit is een workflow-count, geen browse van de klantdatabase; er zijn geen klantdata-chunks geactiveerd. Vraag `welke {WorkflowDomainQuestionLabel(intent.Domain, language)} staan open?` om een begrensde lijst met klantnummers te tonen.",
            $"microLLEM counted {countText} workflow rows for `{scope}` in the mutable customer layer. This is a workflow count, not a customer database browse; no customer data chunks were activated. Ask `which {WorkflowDomainQuestionLabel(intent.Domain, language)} are open?` to show a limited customer-ID list.");
    }

    private static string WorkflowDomainQuestionLabel(string domain, DataLenseLanguage language)
    {
        return domain switch
        {
            "cancellation" => T(language, "opzeggingen", "cancellations"),
            "callback" => T(language, "terugbelafspraken", "callbacks"),
            "complaint" => T(language, "klachten", "complaints"),
            "dpo_hold" => "DPO-holds",
            "limited_offer" => T(language, "limited offers", "limited offers"),
            "device_exchange" => T(language, "toestel-omruilen", "device exchanges"),
            "subscription_change" => T(language, "abonnementswijzigingen", "subscription changes"),
            _ => T(language, "workflows", "workflows")
        };
    }

    private static string WorkflowScopeLabel(string domain, string status, DataLenseLanguage language)
    {
        string domainLabel = domain switch
        {
            "all" => T(language, "alle workflows", "all workflows"),
            "cancellation" => T(language, "opzeggingen", "cancellations"),
            "callback" => T(language, "terugbelafspraken", "callbacks"),
            "complaint" => T(language, "klachten", "complaints"),
            "dpo_hold" => "DPO-holds",
            "limited_offer" => T(language, "limited offers", "limited offers"),
            "device_exchange" => T(language, "toestel-omruilen", "device exchanges"),
            "subscription_change" => T(language, "abonnementswijzigingen", "subscription changes"),
            _ => domain
        };
        string statusLabel = status switch
        {
            "pending" => T(language, "open", "open"),
            "due_today" => T(language, "vandaag", "today"),
            "completed" => T(language, "afgerond", "completed"),
            "cancelled" => T(language, "geannuleerd", "cancelled"),
            "all" => T(language, "alle statussen", "all statuses"),
            _ => status
        };
        return domainLabel + " / " + statusLabel;
    }

    private static string FormatCustomerContextAnswer(VsecIndexLookup lookup, bool existed, MicroLlemBuildResult build, DataLenseLanguage language)
    {
        IReadOnlyDictionary<string, string> f = lookup.Fields;
        string prefix = existed
            ? T(language, "Bestaande klantcontext gebruikt.", "Existing customer context used.")
            : T(
                language,
                $"microLLEM heeft klantcontext gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                $"microLLEM built customer context in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");

        string address = (f.GetValueOrDefault("straat", "") + " " + f.GetValueOrDefault("huisnummer", "")).Trim();
        string mobileFee = FormatMoneyNumber(f.GetValueOrDefault("abonnement_mobiel_maandbedrag", "0"), language);
        string fixedFee = FormatMoneyNumber(f.GetValueOrDefault("abonnement_vast_maandbedrag", "0"), language);
        string outstanding = FormatMoneyNumber(f.GetValueOrDefault("open_amount", "0"), language);
        string customerOutstanding = FormatMoneyNumber(f.GetValueOrDefault("openstaand_bedrag", "0"), language);
        string lifetime = FormatMoneyNumber(f.GetValueOrDefault("lifetime_invoice_amount", "0"), language);

        return T(
            language,
            prefix + Environment.NewLine
            + $"KLANTKAART  {f.GetValueOrDefault("customer_id", "?")}  |  {f.GetValueOrDefault("naam", "?")}" + Environment.NewLine
            + Environment.NewLine
            + "Identiteit" + Environment.NewLine
            + $"  Adres       {address}" + Environment.NewLine
            + $"  Plaats      {f.GetValueOrDefault("postcode", "?")} {f.GetValueOrDefault("woonplaats", "?")}" + Environment.NewLine
            + $"  Contact     {f.GetValueOrDefault("email", "?")}  |  {f.GetValueOrDefault("telefoon", "?")}" + Environment.NewLine
            + Environment.NewLine
            + "Producten" + Environment.NewLine
            + $"  Mobiel      {f.GetValueOrDefault("abonnement_mobiel_type", "-")} ({f.GetValueOrDefault("abonnement_mobiel_status", "-")})  EUR {mobileFee}/mnd" + Environment.NewLine
            + $"  Vast        {f.GetValueOrDefault("abonnement_vast_type", "-")} ({f.GetValueOrDefault("abonnement_vast_status", "-")})  EUR {fixedFee}/mnd" + Environment.NewLine
            + $"  Toestel     {BlankDash(f.GetValueOrDefault("toestel_merk", ""))} {BlankDash(f.GetValueOrDefault("toestel_model", ""))}" + Environment.NewLine
            + Environment.NewLine
            + "Facturen" + Environment.NewLine
            + $"  Totaal      {FormatInt(f.GetValueOrDefault("invoices", "0"), language)} facturen" + Environment.NewLine
            + $"  Open        {FormatInt(f.GetValueOrDefault("open_invoices", "0"), language)} factuur, EUR {outstanding}" + Environment.NewLine
            + $"  Record      EUR {customerOutstanding} openstaand" + Environment.NewLine
            + $"  Lifetime    EUR {lifetime}" + Environment.NewLine
            + Environment.NewLine
            + "Runtime" + Environment.NewLine
            + "  Scope       een klantcontext" + Environment.NewLine
            + "  TTL         30 min na laatste activiteit" + Environment.NewLine
            + "  Audit       customer_context_open geschreven, geen bulk-export",
            prefix + Environment.NewLine
            + $"CUSTOMER CARD  {f.GetValueOrDefault("customer_id", "?")}  |  {f.GetValueOrDefault("naam", "?")}" + Environment.NewLine
            + Environment.NewLine
            + "Identity" + Environment.NewLine
            + $"  Address     {address}" + Environment.NewLine
            + $"  City        {f.GetValueOrDefault("postcode", "?")} {f.GetValueOrDefault("woonplaats", "?")}" + Environment.NewLine
            + $"  Contact     {f.GetValueOrDefault("email", "?")}  |  {f.GetValueOrDefault("telefoon", "?")}" + Environment.NewLine
            + Environment.NewLine
            + "Products" + Environment.NewLine
            + $"  Mobile      {f.GetValueOrDefault("abonnement_mobiel_type", "-")} ({f.GetValueOrDefault("abonnement_mobiel_status", "-")})  EUR {mobileFee}/mo" + Environment.NewLine
            + $"  Fixed       {f.GetValueOrDefault("abonnement_vast_type", "-")} ({f.GetValueOrDefault("abonnement_vast_status", "-")})  EUR {fixedFee}/mo" + Environment.NewLine
            + $"  Device      {BlankDash(f.GetValueOrDefault("toestel_merk", ""))} {BlankDash(f.GetValueOrDefault("toestel_model", ""))}" + Environment.NewLine
            + Environment.NewLine
            + "Invoices" + Environment.NewLine
            + $"  Total       {FormatInt(f.GetValueOrDefault("invoices", "0"), language)} invoices" + Environment.NewLine
            + $"  Open        {FormatInt(f.GetValueOrDefault("open_invoices", "0"), language)} invoice, EUR {outstanding}" + Environment.NewLine
            + $"  Record      EUR {customerOutstanding} outstanding" + Environment.NewLine
            + $"  Lifetime    EUR {lifetime}" + Environment.NewLine
            + Environment.NewLine
            + "Runtime" + Environment.NewLine
            + "  Scope       single customer context" + Environment.NewLine
            + "  TTL         30 min after last activity" + Environment.NewLine
                + "  Audit       customer_context_open written, no bulk export");
    }

    private static string FormatInvoiceContextAnswer(VsecIndexTableLookup lookup, string customerId, bool existed, MicroLlemBuildResult build, DataLenseLanguage language)
    {
        string prefix = build.Intent.Contains("indexed8", StringComparison.OrdinalIgnoreCase)
            ? T(language, "Indexed8 VSEC-superindex gebruikt.", "Indexed8 VSEC superindex used.")
            : existed
            ? T(language, "Bestaande factuurcontext gebruikt.", "Existing invoice context used.")
            : T(
                language,
                $"microLLEM heeft factuurcontext gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                $"microLLEM built invoice context in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");

        if (lookup.Rows.Count == 0)
        {
            return prefix + Environment.NewLine + T(
                language,
                $"Geen facturen gevonden voor klant {customerId}. Er zijn geen factuurdatabronnen buiten deze klantcontext geactiveerd.",
                $"No invoices found for customer {customerId}. No invoice data source outside this customer context was activated.");
        }

        var lines = new List<string>
        {
            prefix,
            T(
                language,
                $"Factuurcontext klant {customerId}. Laatste {lookup.Rows.Count} facturen, begrensd tot deze klant.",
                $"Invoice context for customer {customerId}. Latest {lookup.Rows.Count} invoices, limited to this customer."),
            string.Empty
        };

        int index = 1;
        foreach (IReadOnlyDictionary<string, string> row in lookup.Rows.Take(12))
        {
            string status = row.GetValueOrDefault("check_status", "OK");
            string marker = string.Equals(status, "CHECK", StringComparison.OrdinalIgnoreCase) ? "  CONTROLE" : "";
            lines.Add(
                index.ToString(CultureInfo.InvariantCulture)
                + ". "
                + row.GetValueOrDefault("factuur_nummer", "?")
                + " | "
                + row.GetValueOrDefault("factuur_datum", "?")
                + " | "
                + row.GetValueOrDefault("status_betaling", "?")
                + " | EUR "
                + FormatMoneyNumber(row.GetValueOrDefault("totaal_incl_btw", "0"), language)
                + " | "
                + FormatInt(row.GetValueOrDefault("line_count", "0"), language)
                + " regels"
                + marker);

            if (string.Equals(status, "CHECK", StringComparison.OrdinalIgnoreCase))
                lines.Add("   reden: " + row.GetValueOrDefault("check_reason", "-"));
            index++;
        }

        lines.Add(string.Empty);
        lines.Add(T(
            language,
            "Open detail met: `open factuur TN-2025-... klant " + customerId + "`. Betwisten kan daarna als klantactie.",
            "Open detail with: `open invoice TN-2025-... customer " + customerId + "`. You can dispute it afterwards as a customer action."));
        return string.Join(Environment.NewLine, lines);
    }

    private static string FormatInvoiceDetailAnswer(VsecIndexTableLookup lookup, string customerId, string invoiceRef, bool existed, MicroLlemBuildResult build, DataLenseLanguage language)
    {
        string prefix = existed
            ? T(language, "Bestaande factuurdetailcontext gebruikt.", "Existing invoice-detail context used.")
            : T(
                language,
                $"microLLEM heeft factuurdetail gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                $"microLLEM built invoice detail in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");

        IReadOnlyDictionary<string, string>? summary = lookup.Rows.FirstOrDefault(row => string.Equals(row.GetValueOrDefault("record_type", ""), "SUMMARY", StringComparison.OrdinalIgnoreCase));
        IEnumerable<IReadOnlyDictionary<string, string>> detailRows = lookup.Rows.Where(row => string.Equals(row.GetValueOrDefault("record_type", ""), "LINE", StringComparison.OrdinalIgnoreCase));
        if (summary is null)
        {
            return prefix + Environment.NewLine + T(language, "Factuurdetail bevat geen samenvatting.", "Invoice detail has no summary.");
        }

        var lines = new List<string>
        {
            prefix,
            T(
                language,
                "TELNOVA FACTUUR",
                "TELNOVA INVOICE"),
            "============================================================",
            T(language, "Factuurnummer", "Invoice number").PadRight(18) + summary.GetValueOrDefault("factuur_nummer", invoiceRef),
            T(language, "Klant", "Customer").PadRight(18) + customerId,
            T(language, "Factuurdatum", "Invoice date").PadRight(18) + summary.GetValueOrDefault("factuur_datum", "?"),
            T(language, "Betaalstatus", "Payment status").PadRight(18) + summary.GetValueOrDefault("status_betaling", "?"),
            T(language, "Totaal incl. btw", "Total incl. VAT").PadRight(18) + "EUR " + FormatMoneyNumber(summary.GetValueOrDefault("bedrag_incl_btw", "0"), language),
            T(language, "Controle", "Check").PadRight(18) + summary.GetValueOrDefault("check_status", "OK") + " - " + summary.GetValueOrDefault("check_reason", "-"),
            string.Empty,
            T(language, "Factuurregels", "Invoice lines"),
            "------------------------------------------------------------"
        };

        foreach (IReadOnlyDictionary<string, string> row in detailRows.Take(18))
        {
            lines.Add(
                Short(row.GetValueOrDefault("regel_type", "?"), 22).PadRight(24)
                + Short(row.GetValueOrDefault("omschrijving", "?"), 34).PadRight(36)
                + "EUR "
                + FormatMoneyNumber(row.GetValueOrDefault("bedrag_incl_btw", "0"), language));
        }

        lines.Add("------------------------------------------------------------");
        lines.Add(string.Empty);
        if (string.Equals(summary.GetValueOrDefault("check_status", ""), "CHECK", StringComparison.OrdinalIgnoreCase))
        {
            lines.Add(T(
                language,
                "Voorstel: start `Factuur betwisten` binnen deze klantcontext. De betwisting wordt als mutable workflow vastgelegd; geen bulk-factuurdatabase geactiveerd.",
                "Proposal: start `Dispute invoice` inside this customer context. The dispute is stored as a mutable workflow; no bulk invoice database is activated."));
        }
        else
        {
            lines.Add(T(
                language,
                "Geen automatische fout gevonden. Medewerker kan alsnog een factuurbetwisting openen met toelichting van de klant.",
                "No automatic error found. The agent can still open an invoice dispute with the customer's explanation."));
        }

        return string.Join(Environment.NewLine, lines);
    }

    private static string Short(string value, int maxLength)
    {
        string clean = string.Join(' ', (value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return clean.Length <= maxLength ? clean : clean[..Math.Max(0, maxLength - 3)] + "...";
    }

    private static string FormatCustomerSearchAnswer(VsecIndexTableLookup lookup, string nameQuery, bool existed, MicroLlemBuildResult build, DataLenseLanguage language)
    {
        string prefix = existed
            ? T(language, "Bestaande zoekcontext gebruikt.", "Existing search context used.")
            : T(
                language,
                $"microLLEM heeft beperkte klantzoekcontext gebouwd in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.",
                $"microLLEM built limited customer search context in {FormatInt(build.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture), language)} ms.");

        if (lookup.Rows.Count == 0)
        {
            return T(
                language,
                $"{prefix}{Environment.NewLine}Geen klantkandidaten gevonden voor `{nameQuery}`. Vraag om klantnummer, postcode of extra naamdeel.",
                $"{prefix}{Environment.NewLine}No customer candidates found for `{nameQuery}`. Ask for customer number, postcode, or another name part.");
        }

        string total = lookup.Rows[0].GetValueOrDefault("total_matches", lookup.Rows.Count.ToString(CultureInfo.InvariantCulture));
        var lines = lookup.Rows.Select(row =>
            T(
                language,
                $"{row.GetValueOrDefault("rank", "?")}. {row.GetValueOrDefault("customer_id", "?")} - {row.GetValueOrDefault("naam", "?")} - {row.GetValueOrDefault("woonplaats", "?")} ({row.GetValueOrDefault("postcode", "?")})",
                $"{row.GetValueOrDefault("rank", "?")}. {row.GetValueOrDefault("customer_id", "?")} - {row.GetValueOrDefault("naam", "?")} - {row.GetValueOrDefault("woonplaats", "?")} ({row.GetValueOrDefault("postcode", "?")})"));

        return T(
            language,
            $"{prefix}{Environment.NewLine}Bedoelt u een van deze klanten? {FormatInt(total, language)} mogelijke matches; maximaal 10 getoond." + Environment.NewLine
            + string.Join(Environment.NewLine, lines)
            + Environment.NewLine
            + "Open daarna exact één klant, bijvoorbeeld: `Open klant 00000008`.",
            $"{prefix}{Environment.NewLine}Did you mean one of these customers? {FormatInt(total, language)} possible matches; showing at most 10." + Environment.NewLine
            + string.Join(Environment.NewLine, lines)
            + Environment.NewLine
            + "Then open exactly one customer, for example: `Open customer 00000008`.");
    }

    private static string FormatCustomerDirectorySearchAnswer(CustomerDirectoryLookup lookup, string nameQuery, DataLenseLanguage language)
    {
        if (!lookup.IndexPresent)
        {
            return T(
                language,
                "microLLEM heeft hiervoor een customer-directory index nodig op de carrier. Bouw of kopieer `DataLens\\indexes\\customer_directory.csv` en probeer opnieuw.",
                "microLLEM needs a customer-directory index on the carrier. Build or copy `DataLens\\indexes\\customer_directory.csv` and try again.");
        }

        string prefix = T(
            language,
            $"Bestaande carrier-index gebruikt (`customer_directory`). Lookup: {FormatInt(Math.Max(1, lookup.ElapsedMicroseconds / 1000).ToString(CultureInfo.InvariantCulture), language)} ms.",
            $"Existing carrier index used (`customer_directory`). Lookup: {FormatInt(Math.Max(1, lookup.ElapsedMicroseconds / 1000).ToString(CultureInfo.InvariantCulture), language)} ms.");

        if (lookup.Rows.Count == 0)
        {
            return T(
                language,
                $"{prefix}{Environment.NewLine}Geen klantkandidaten gevonden voor `{nameQuery}`. Probeer achternaam + woonplaats, telefoon, postcode of klantnummer.",
                $"{prefix}{Environment.NewLine}No customer candidates found for `{nameQuery}`. Try surname + city, phone, postcode, or customer number.");
        }

        var lines = lookup.Rows.Select(row =>
            T(
                language,
                $"{row.GetValueOrDefault("rank", "?")}. {row.GetValueOrDefault("customer_id", "?")} - {row.GetValueOrDefault("naam", "?")} - {row.GetValueOrDefault("woonplaats", "?")} ({row.GetValueOrDefault("postcode", "?")})",
                $"{row.GetValueOrDefault("rank", "?")}. {row.GetValueOrDefault("customer_id", "?")} - {row.GetValueOrDefault("naam", "?")} - {row.GetValueOrDefault("woonplaats", "?")} ({row.GetValueOrDefault("postcode", "?")})"));
        string exampleCustomer = lookup.Rows[0].GetValueOrDefault("customer_id", "00000008");

        return T(
            language,
            $"{prefix}{Environment.NewLine}Bedoelt u een van deze klanten? {FormatInt(lookup.TotalMatches.ToString(CultureInfo.InvariantCulture), language)} mogelijke matches; maximaal 10 getoond." + Environment.NewLine
            + string.Join(Environment.NewLine, lines)
            + Environment.NewLine
            + $"Open daarna exact een klant, bijvoorbeeld: `Open klant {exampleCustomer}`.",
            $"{prefix}{Environment.NewLine}Did you mean one of these customers? {FormatInt(lookup.TotalMatches.ToString(CultureInfo.InvariantCulture), language)} possible matches; showing at most 10." + Environment.NewLine
            + string.Join(Environment.NewLine, lines)
            + Environment.NewLine
            + $"Then open exactly one customer, for example: `Open customer {exampleCustomer}`.");
    }

    private static string BlankDash(string value)
    {
        return string.IsNullOrWhiteSpace(value) ? "-" : value;
    }

    private static string FormatAverage(string amount, string count, DataLenseLanguage language)
    {
        if (!decimal.TryParse(amount, NumberStyles.Number, CultureInfo.InvariantCulture, out decimal amountValue)
            || !decimal.TryParse(count, NumberStyles.Number, CultureInfo.InvariantCulture, out decimal countValue)
            || countValue == 0)
        {
            return T(language, "n.v.t.", "n/a");
        }

        return (amountValue / countValue).ToString("N2", Culture(language));
    }

    private static string GenderLabel(string genderCode, DataLenseLanguage language)
    {
        return genderCode == "M"
            ? T(language, "mannelijke", "male")
            : T(language, "vrouwelijke", "female");
    }

    private static string AgingLabel(string agingBucket, DataLenseLanguage language)
    {
        return agingBucket switch
        {
            "0_30" => T(language, "0-30 dagen", "0-30 days"),
            "31_60" => T(language, "31-60 dagen", "31-60 days"),
            "61_90" => T(language, "61-90 dagen", "61-90 days"),
            "90_plus" or "OVER_90" => T(language, "90+ dagen", "90+ days"),
            "OVER_60" => T(language, "ouder dan 60 dagen", "over 60 days"),
            "OVER_30" => T(language, "ouder dan 30 dagen", "over 30 days"),
            _ => T(language, "alle aging-buckets", "all aging buckets")
        };
    }

    private static string? DetectGenderCode(string normalized)
    {
        if (normalized.Contains("mannen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("mannelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" male", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" men", StringComparison.OrdinalIgnoreCase))
        {
            return "M";
        }

        if (normalized.Contains("vrouwen", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("vrouwelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" female", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(" women", StringComparison.OrdinalIgnoreCase))
        {
            return "V";
        }

        return null;
    }

    private static string? DetectSubscriptionSegment(string normalized)
    {
        if (normalized.Contains("zakelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("business", StringComparison.OrdinalIgnoreCase))
            return "business";
        if (normalized.Contains("premium", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("superunlimited", StringComparison.OrdinalIgnoreCase))
            return "premium";
        if (normalized.Contains("unlimited", StringComparison.OrdinalIgnoreCase))
            return "unlimited";
        if (normalized.Contains("family", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("familie", StringComparison.OrdinalIgnoreCase))
            return "family";
        if (normalized.Contains("kids", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("kind", StringComparison.OrdinalIgnoreCase))
            return "kids";
        if (normalized.Contains("basis", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("basic", StringComparison.OrdinalIgnoreCase))
            return "basic";
        if (normalized.Contains("value", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("sim-only", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("sim only", StringComparison.OrdinalIgnoreCase))
            return "value";
        if (normalized.Contains("mainstream", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("30gb", StringComparison.OrdinalIgnoreCase))
            return "mainstream";
        if (normalized.Contains("geen mobiel", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("zonder mobiel", StringComparison.OrdinalIgnoreCase))
            return "none";

        return null;
    }

    private static string? DetectMarketSegment(string normalized)
    {
        if (normalized.Contains("zakelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("business", StringComparison.OrdinalIgnoreCase))
            return "Zakelijk";
        if (normalized.Contains("consument", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("consumer", StringComparison.OrdinalIgnoreCase))
            return "Consument";

        return null;
    }

    private static string? DetectAgingBucket(string normalized)
    {
        if (normalized.Contains("31-60", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("31 tot 60", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("31 t/m 60", StringComparison.OrdinalIgnoreCase))
            return "31_60";
        if (normalized.Contains("61-90", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("61 tot 90", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("61 t/m 90", StringComparison.OrdinalIgnoreCase))
            return "61_90";
        if (normalized.Contains("0-30", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("0 tot 30", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("0 t/m 30", StringComparison.OrdinalIgnoreCase))
            return "0_30";

        if (normalized.Contains("90+", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("ouder dan 90", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("meer dan 90", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("boven 90", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("over 90", StringComparison.OrdinalIgnoreCase))
            return "OVER_90";
        if (normalized.Contains("ouder dan 60", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("meer dan 60", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("boven 60", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("over 60", StringComparison.OrdinalIgnoreCase))
            return "OVER_60";
        if (normalized.Contains("ouder dan 30", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("meer dan 30", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("boven 30", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("over 30", StringComparison.OrdinalIgnoreCase))
            return "OVER_30";

        if (normalized.Contains("90", StringComparison.OrdinalIgnoreCase))
            return "90_plus";
        if (normalized.Contains("60", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("61", StringComparison.OrdinalIgnoreCase))
            return "61_90";
        if (normalized.Contains("30", StringComparison.OrdinalIgnoreCase))
            return "0_30";

        return null;
    }

    private static string FormatInt(string value, DataLenseLanguage language)
    {
        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed.ToString("N0", Culture(language))
            : value;
    }

    private static string FormatMoneyNumber(string value, DataLenseLanguage language)
    {
        return decimal.TryParse(value, NumberStyles.Number | NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out decimal parsed)
            ? parsed.ToString("N2", Culture(language))
            : value;
    }

    private static CultureInfo Culture(DataLenseLanguage language)
    {
        return language == DataLenseLanguage.English
            ? CultureInfo.GetCultureInfo("en-US")
            : CultureInfo.GetCultureInfo("nl-NL");
    }

    private static string T(DataLenseLanguage language, string dutch, string english)
    {
        return language == DataLenseLanguage.English ? english : dutch;
    }

    private static bool LooksLikeCustomersInNetherlands(string normalized)
    {
        bool customerIntent = normalized.Contains("klant", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("customers", StringComparison.OrdinalIgnoreCase);
        bool countryIntent = normalized.Contains("nederland", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("landelijk", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("totaal", StringComparison.OrdinalIgnoreCase);
        bool hasDimensions = HasAny(
            normalized,
            "man",
            "mannen",
            "mannelijk",
            "vrouw",
            "vrouwen",
            "vrouwelijk",
            "boven",
            "ouder dan",
            "tussen",
            "leeftijd",
            " jaar",
            "van ");
        return customerIntent && countryIntent && !hasDimensions;
    }

    private static bool LooksLikeRevenueByCity(string normalized, out string city)
    {
        bool revenueIntent = normalized.Contains("omzet", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("revenue", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("factuur", StringComparison.OrdinalIgnoreCase);
        if (!revenueIntent)
        {
            city = string.Empty;
            return false;
        }

        return TryFindCity(normalized, out city);
    }

    private static bool LooksLikeRevenueByMonth(string normalized, out string period, out string periodLabel)
    {
        if (TryFindPeriod(normalized, out period, out periodLabel))
            return normalized.Contains("omzet") || normalized.Contains("revenue") || normalized.Contains("factuur");

        period = string.Empty;
        periodLabel = string.Empty;
        return false;
    }

    private static bool TryFindPeriod(string normalized, out string period, out string periodLabel)
    {
        var months = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["januari"] = "01",
            ["january"] = "01",
            ["februari"] = "02",
            ["february"] = "02",
            ["maart"] = "03",
            ["march"] = "03",
            ["april"] = "04",
            ["mei"] = "05",
            ["may"] = "05",
            ["juni"] = "06",
            ["june"] = "06",
            ["juli"] = "07",
            ["july"] = "07",
            ["augustus"] = "08",
            ["august"] = "08",
            ["september"] = "09",
            ["oktober"] = "10",
            ["october"] = "10",
            ["november"] = "11",
            ["december"] = "12"
        };

        foreach ((string monthName, string monthNumber) in months)
        {
            if (normalized.Contains(monthName, StringComparison.OrdinalIgnoreCase) && normalized.Contains("2025"))
            {
                period = "2025-" + monthNumber;
                periodLabel = monthName + " 2025";
                return true;
            }
        }

        period = string.Empty;
        periodLabel = string.Empty;
        return false;
    }

    private static bool TryFindCity(string normalized, out string city)
    {
        foreach ((string alias, string canonical) in CityLexicon.Value)
        {
            if (!ContainsAlias(normalized, alias))
                continue;

            city = canonical;
            return true;
        }

        city = string.Empty;
        return false;
    }

    private static bool IsNetherlandsScope(string city)
    {
        return string.Equals(city, "Nederland", StringComparison.OrdinalIgnoreCase);
    }

    private static bool ContainsAlias(string normalized, string alias)
    {
        int start = 0;
        while (start < normalized.Length)
        {
            int index = normalized.IndexOf(alias, start, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
                return false;

            int end = index + alias.Length;
            bool leftBoundary = index == 0 || !char.IsLetterOrDigit(normalized[index - 1]);
            bool rightBoundary = end >= normalized.Length || !char.IsLetterOrDigit(normalized[end]);
            if (leftBoundary && rightBoundary)
                return true;

            start = index + 1;
        }

        return false;
    }

    private static (string Alias, string Canonical)[] BuildCityLexicon()
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string alias, string canonical) in CityAliases())
            entries[alias] = canonical;

        DataLenseCityLexicon.AddVsecProjectedCities(entries);

        return entries
            .OrderByDescending(item => item.Key.Length)
            .Select(item => (item.Key, item.Value))
            .ToArray();
    }

    private static (string Alias, string Canonical)[] CityAliases()
    {
        return
        [
            ("tilburg", "Tilburg"),
            ("amsterdam", "Amsterdam"),
            ("amstedam", "Amsterdam"),
            ("amsterdan", "Amsterdam"),
            ("rotterdam", "Rotterdam"),
            ("utrecht", "Utrecht"),
            ("eindhoven", "Eindhoven"),
            ("groningen", "Groningen"),
            ("den haag", "'s-Gravenhage"),
            ("'s-gravenhage", "'s-Gravenhage"),
            ("breda", "Breda"),
            ("nijmegen", "Nijmegen"),
            ("haarlem", "Haarlem"),
            ("arnhem", "Arnhem"),
            ("enschede", "Enschede"),
            ("apeldoorn", "Apeldoorn"),
            ("amersfoort", "Amersfoort"),
            ("zwolle", "Zwolle"),
            ("maastricht", "Maastricht"),
            ("leiden", "Leiden"),
            ("dordrecht", "Dordrecht"),
            ("zaandam", "Zaandam"),
            ("almere", "Almere"),
            ("alkmaar", "Alkmaar"),
            ("leeuwarden", "Leeuwarden"),
            ("deventer", "Deventer"),
            ("delft", "Delft"),
            ("gouda", "Gouda"),
            ("hilversum", "Hilversum"),
            ("heerlen", "Heerlen"),
            ("sittard", "Sittard"),
            ("roermond", "Roermond"),
            ("venlo", "Venlo"),
            ("oss", "Oss"),
            ("helmond", "Helmond"),
            ("roosendaal", "Roosendaal"),
            ("bergen op zoom", "Bergen op Zoom"),
            ("hoorn", "Hoorn"),
            ("purmerend", "Purmerend"),
            ("lelystad", "Lelystad"),
            ("ede", "Ede"),
            ("veenendaal", "Veenendaal"),
            ("doetinchem", "Doetinchem"),
            ("emmen", "Emmen"),
            ("assen", "Assen"),
            ("meppel", "Meppel"),
            ("kampen", "Kampen"),
            ("hengelo", "Hengelo"),
            ("almelo", "Almelo"),
            ("hoogeveen", "Hoogeveen")
        ];
    }
}
