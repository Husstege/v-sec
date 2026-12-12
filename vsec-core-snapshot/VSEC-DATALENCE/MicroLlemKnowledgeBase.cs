using System.Globalization;
using System.IO;

namespace Vsec.Apps.DataLense;

internal enum MicroLlemPlanKind
{
    UnsupportedDemographicFilter,
    CustomersTotal,
    CustomersByCity,
    CustomersByCityGender,
    CustomersByCityAgeFloor,
    CustomersByCityAgeRange,
    RevenueByCity,
    RevenueByCityMonth,
    OpenInvoicesByCity
}

internal sealed record MicroLlemPlan(
    MicroLlemPlanKind Kind,
    string Intent,
    string Projection,
    IReadOnlyDictionary<string, string> Filters,
    string ReaderStatus);

internal sealed class MicroLlemKnowledgeBase
{
    public static MicroLlemKnowledgeBase Current { get; } = new();

    private readonly Lazy<(string Alias, string Canonical)[]> _cityLexicon = new(BuildCityLexicon);

    private MicroLlemKnowledgeBase()
    {
    }

    public bool TryPlanAggregate(string normalized, out MicroLlemPlan plan)
    {
        plan = EmptyPlan();

        string? detectedGender = DetectGenderCode(normalized);
        AgeQuery detectedAge = DetectAgeQuery(normalized);
        bool demographicCustomerMeasure = HasAny(normalized, "hoeveel", "aantal", "count", "how many")
            && (detectedGender is not null || detectedAge.Kind != AgeQueryKind.None);
        bool customerMeasure = HasAny(normalized, "klant", "klanten", "customer", "customers")
            || demographicCustomerMeasure;
        bool revenueMeasure = HasAny(normalized, "omzet", "revenue");
        bool invoiceMeasure = HasAny(normalized, "factuur", "facturen", "invoice", "invoices");
        bool outstandingMeasure = HasAny(normalized, "openstaand", "openstaande", "onbetaald", "niet betaald", "outstanding", "unpaid");

        if (customerMeasure && detectedAge.Kind == AgeQueryKind.Invalid)
        {
            plan = new MicroLlemPlan(
                MicroLlemPlanKind.UnsupportedDemographicFilter,
                "microLLEM_refused:unsupported_demographic_filter",
                "no_projection_activated",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["reason"] = "unsupported_age_filter",
                    ["age_hint"] = detectedAge.Min.ToString(CultureInfo.InvariantCulture)
                },
                "READER ACTIVE - invalid demographic filter, no chunks activated");
            return true;
        }

        if (invoiceMeasure && outstandingMeasure)
        {
            string openCity = IsCountryScope(normalized) ? "Nederland" : string.Empty;
            if (openCity.Length > 0 || TryFindCity(normalized, out openCity))
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.OpenInvoicesByCity,
                    "microLLEM_plan:open_invoices_by_city_aging_segment_cube",
                    "open_invoices_by_city_aging_segment_cube",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = openCity,
                        ["aging_bucket"] = DetectAgingBucket(normalized) ?? "ALL",
                        ["market_segment"] = DetectMarketSegment(normalized) ?? "ALL"
                    },
                    "READER ACTIVE - microLLEM mapped variables to outstanding-invoices cube");
                return true;
            }
        }

        if (customerMeasure && IsCountryScope(normalized))
        {
            string? countryGender = DetectGenderCode(normalized);
            AgeQuery countryAge = DetectAgeQuery(normalized);
            if (countryAge.Kind == AgeQueryKind.Range)
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.CustomersByCityAgeRange,
                    "microLLEM_plan:customers_by_country_age_gender_cube",
                    "customers_by_city_age_gender_cube",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = "Nederland",
                        ["gender"] = countryGender ?? "ALL",
                        ["min_age"] = countryAge.Min.ToString(CultureInfo.InvariantCulture),
                        ["max_age"] = countryAge.Max.ToString(CultureInfo.InvariantCulture)
                    },
                    "READER ACTIVE - microLLEM mapped country variables to parametric age cube");
                return true;
            }

            if (countryAge.Kind == AgeQueryKind.Floor)
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.CustomersByCityAgeFloor,
                    "microLLEM_plan:customers_by_country_age_floor",
                    "customers_by_city_gender_min_age_floor",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = "Nederland",
                        ["gender"] = countryGender ?? "ALL",
                        ["min_age"] = countryAge.Min.ToString(CultureInfo.InvariantCulture)
                    },
                    "READER ACTIVE - microLLEM mapped country variables to reusable age-floor projection");
                return true;
            }

            if (countryGender is not null)
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.CustomersByCityGender,
                    "microLLEM_plan:customers_by_country_gender",
                    "customers_by_city_gender",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = "Nederland",
                        ["gender"] = countryGender
                    },
                    "READER ACTIVE - microLLEM mapped country variables to gender projection");
                return true;
            }

            plan = new MicroLlemPlan(
                MicroLlemPlanKind.CustomersTotal,
                "microLLEM_plan:customers_total",
                "customers_by_city",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["scope"] = "Nederland"
                },
                "READER ACTIVE - microLLEM mapped to country aggregate projection");
            return true;
        }

        if (customerMeasure && TryFindCity(normalized, out string city))
        {
            string? gender = DetectGenderCode(normalized);
            AgeQuery age = DetectAgeQuery(normalized);
            if (age.Kind == AgeQueryKind.Range)
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.CustomersByCityAgeRange,
                    "microLLEM_plan:customers_by_city_age_gender_cube",
                    "customers_by_city_age_gender_cube",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["gender"] = gender ?? "ALL",
                        ["min_age"] = age.Min.ToString(CultureInfo.InvariantCulture),
                        ["max_age"] = age.Max.ToString(CultureInfo.InvariantCulture)
                    },
                    "READER ACTIVE - microLLEM mapped variables to parametric age cube");
                return true;
            }

            if (age.Kind == AgeQueryKind.Floor)
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.CustomersByCityAgeFloor,
                    "microLLEM_plan:customers_by_city_age_floor",
                    "customers_by_city_gender_min_age_floor",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["gender"] = gender ?? "ALL",
                        ["min_age"] = age.Min.ToString(CultureInfo.InvariantCulture)
                    },
                    "READER ACTIVE - microLLEM mapped variables to reusable age-floor projection");
                return true;
            }

            if (gender is not null)
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.CustomersByCityGender,
                    "microLLEM_plan:customers_by_city_gender",
                    "customers_by_city_gender",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = city,
                        ["gender"] = gender
                    },
                    "READER ACTIVE - microLLEM mapped variables to gender projection");
                return true;
            }

            plan = new MicroLlemPlan(
                MicroLlemPlanKind.CustomersByCity,
                "microLLEM_plan:customers_by_city",
                "customers_by_city",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = city
                },
                "READER ACTIVE - microLLEM mapped city variable to aggregate projection");
            return true;
        }

        if (revenueMeasure && TryFindCity(normalized, out string revenueCity))
        {
            if (TryFindPeriod(normalized, out string period, out string periodLabel))
            {
                plan = new MicroLlemPlan(
                    MicroLlemPlanKind.RevenueByCityMonth,
                    "microLLEM_plan:revenue_by_city_month_subscription_cube",
                    "revenue_by_city_month_subscription_cube",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["city"] = revenueCity,
                        ["period"] = period,
                        ["period_label"] = periodLabel,
                        ["subscription_segment"] = "ALL"
                    },
                    "READER ACTIVE - microLLEM mapped revenue variables to parametric revenue cube");
                return true;
            }

            plan = new MicroLlemPlan(
                MicroLlemPlanKind.RevenueByCity,
                "microLLEM_plan:revenue_by_city",
                "revenue_by_city",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["city"] = revenueCity
                },
                "READER ACTIVE - microLLEM mapped city variable to revenue projection");
            return true;
        }

        return false;
    }

    public bool TryFindCity(string normalized, out string city)
    {
        foreach ((string alias, string canonical) in _cityLexicon.Value)
        {
            if (!ContainsAlias(normalized, alias))
                continue;

            city = canonical;
            return true;
        }

        city = string.Empty;
        return false;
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

    private static MicroLlemPlan EmptyPlan()
    {
        return new MicroLlemPlan(
            MicroLlemPlanKind.CustomersByCity,
            string.Empty,
            string.Empty,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            string.Empty);
    }

    private static bool HasAny(string normalized, params string[] terms)
    {
        return terms.Any(term => normalized.Contains(term, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsCountryScope(string normalized)
    {
        return HasAny(normalized, "nederland", "landelijk", "heel nederland", "totaal", "nationaal");
    }

    private static string? DetectGenderCode(string normalized)
    {
        if (HasAny(normalized, "mannen", "mannelijk", "manlijke", "mannelijke", " male", " men"))
            return "M";
        if (HasAny(normalized, "vrouwen", "vrouwelijk", "vrouwelijke", " female", " women"))
            return "V";
        return null;
    }

    private static AgeQuery DetectAgeQuery(string normalized)
    {
        List<int> ages = ExtractAgeNumbers(normalized);
        bool rangeIntent = HasAny(normalized, "tussen", "tossen", "tusssen", "between", "van ") && HasAny(normalized, " en ", " tot ", " t/m ", "-");
        if (rangeIntent && ages.Count >= 2)
        {
            int min = Math.Min(ages[0], ages[1]);
            int max = Math.Max(ages[0], ages[1]);
            if (min >= 18 && max <= 120)
                return new AgeQuery(AgeQueryKind.Range, min, max);
        }

        bool floorIntent = HasAny(normalized, "boven", "ouder dan", "meer dan", "plus", "+", "over", "vanaf", "older than", "aged");
        if (floorIntent && ages.Count >= 1)
        {
            int min = ages[0];
            if (min >= 18 && min <= 120)
                return new AgeQuery(AgeQueryKind.Floor, min, 120);
        }

        bool exactIntent = HasAny(normalized, "van ", "leeftijd", "jaar", "years old");
        if (exactIntent && ages.Count >= 1)
        {
            int age = ages[0];
            if (age >= 18 && age <= 120)
                return new AgeQuery(AgeQueryKind.Range, age, age);
        }

        bool ageIntent = rangeIntent || floorIntent || exactIntent || HasAny(normalized, "leeftijd", "jaar", "age", "aged", "ouder", "jonger");
        if (ageIntent && ages.Count >= 1)
            return new AgeQuery(AgeQueryKind.Invalid, ages[0], ages[0]);

        return new AgeQuery(AgeQueryKind.None, 0, 0);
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
            ("eenentwintig", 21),
            ("tweeentwintig", 22),
            ("drieentwintig", 23),
            ("vierentwintig", 24),
            ("vijfentwintig", 25),
            ("dertig", 30),
            ("veertig", 40),
            ("vijftig", 50),
            ("zestig", 60),
            ("zeventien", 17),
            ("zeventig", 70),
            ("tachtig", 80),
            ("negentig", 90),
            ("honderd", 100),
            ("eighteen", 18),
            ("twenty", 20),
            ("thirty", 30),
            ("forty", 40),
            ("fifty", 50),
            ("sixty", 60),
            ("seventeen", 17),
            ("seventy", 70),
            ("eighty", 80),
            ("ninety", 90)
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

    private static string? DetectMarketSegment(string normalized)
    {
        if (HasAny(normalized, "zakelijk", "business"))
            return "Zakelijk";
        if (HasAny(normalized, "consument", "consumer"))
            return "Consument";
        return null;
    }

    private static string? DetectAgingBucket(string normalized)
    {
        if (HasAny(normalized, "31-60", "31 tot 60", "31 t/m 60"))
            return "31_60";
        if (HasAny(normalized, "61-90", "61 tot 90", "61 t/m 90"))
            return "61_90";
        if (HasAny(normalized, "0-30", "0 tot 30", "0 t/m 30"))
            return "0_30";
        if (HasAny(normalized, "90+", "90 dagen", "ouder dan 90", "meer dan 90", "boven 90", "over 90"))
            return "OVER_90";
        if (HasAny(normalized, "ouder dan 60", "meer dan 60", "boven 60", "over 60"))
            return "OVER_60";
        if (HasAny(normalized, "ouder dan 30", "meer dan 30", "boven 30", "over 30"))
            return "OVER_30";
        if (normalized.Contains("90", StringComparison.OrdinalIgnoreCase))
            return "90_plus";
        if (normalized.Contains("60", StringComparison.OrdinalIgnoreCase) || normalized.Contains("61", StringComparison.OrdinalIgnoreCase))
            return "61_90";
        if (normalized.Contains("30", StringComparison.OrdinalIgnoreCase))
            return "0_30";
        return null;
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
            if (normalized.Contains(monthName, StringComparison.OrdinalIgnoreCase) && normalized.Contains("2025", StringComparison.OrdinalIgnoreCase))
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

    private static (string Alias, string Canonical)[] BuildCityLexicon()
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["den haag"] = "'s-Gravenhage",
            ["'s-gravenhage"] = "'s-Gravenhage",
            ["s gravenhage"] = "'s-Gravenhage",
            ["amstedam"] = "Amsterdam",
            ["amsterdan"] = "Amsterdam"
        };

        DataLenseCityLexicon.AddVsecProjectedCities(entries);

        return entries
            .Where(item => !string.IsNullOrWhiteSpace(item.Key))
            .OrderByDescending(item => item.Key.Length)
            .Select(item => (item.Key, item.Value))
            .ToArray();
    }

    private static void AddCityAlias(Dictionary<string, string> entries, string alias, string city)
    {
        string clean = alias.Trim().ToLowerInvariant();
        if (clean.Length > 0)
            entries.TryAdd(clean, city);
    }

    private enum AgeQueryKind
    {
        None,
        Invalid,
        Floor,
        Range
    }

    private readonly record struct AgeQuery(AgeQueryKind Kind, int Min, int Max);
}
