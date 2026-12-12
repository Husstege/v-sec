using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using Vsec.Apps.DataLense;

namespace Vsec.Apps.DataLense.SandboxHost;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += App_DispatcherUnhandledException;

        try
        {
            if (TryRunHeadlessMeasurement(e.Args, out string? headlessError))
            {
                Shutdown(string.IsNullOrWhiteSpace(headlessError) ? 0 : -1);
                return;
            }

            var window = new MainWindow();
            MainWindow = window;
            window.Show();
        }
        catch (Exception ex)
        {
            WriteCrashLog(ex);
            MessageBox.Show(
                ex.ToString(),
                "VSEC-DataLense sandbox startup failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(-1);
        }
    }

    private static void App_DispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        WriteCrashLog(e.Exception);
        MessageBox.Show(
            e.Exception.ToString(),
            "VSEC-DataLense sandbox failed",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
        Current.Shutdown(-1);
    }

    private static void WriteCrashLog(Exception ex)
    {
        try
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "VSEC");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "datalense-sandbox-crash.log"), ex.ToString());
        }
        catch
        {
            try
            {
                string fallback = Path.Combine(Path.GetTempPath(), "datalense-sandbox-crash.log");
                File.WriteAllText(fallback, ex.ToString());
            }
            catch
            {
                // Last-resort crash logging must not hide the original startup failure.
            }
        }
    }

    private static bool TryRunHeadlessMeasurement(string[] args, out string? error)
    {
        error = null;
        bool headlessFromArgs = args.Any(arg => string.Equals(arg, "--headless-measure", StringComparison.OrdinalIgnoreCase));
        bool headlessFromEnv = string.Equals(Environment.GetEnvironmentVariable("VSEC_DATALENSE_HEADLESS_MEASURE"), "1", StringComparison.Ordinal);
        if (!headlessFromArgs && !headlessFromEnv)
            return false;

        string role = ReadArg(args, "--role") ?? Environment.GetEnvironmentVariable("VSEC_DATALENSE_HEADLESS_ROLE") ?? "Marketing-analist";
        string question = ReadArg(args, "--question") ?? Environment.GetEnvironmentVariable("VSEC_DATALENSE_HEADLESS_QUESTION") ?? "hoeveel klanten in Amsterdam";
        string language = ReadArg(args, "--language") ?? Environment.GetEnvironmentVariable("VSEC_DATALENSE_HEADLESS_LANGUAGE") ?? "nl";
        string? outputPath = ReadArg(args, "--out") ?? Environment.GetEnvironmentVariable("VSEC_DATALENSE_HEADLESS_OUT");

        try
        {
            DataLenseHeadlessResult result = DataLenseHeadlessQuery.Run(role, question, language);
            string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });

            if (string.IsNullOrWhiteSpace(outputPath))
            {
                Console.WriteLine(json);
                return true;
            }

            string? outputDir = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrWhiteSpace(outputDir))
                Directory.CreateDirectory(outputDir);

            File.WriteAllText(outputPath, json);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.ToString();
            if (!string.IsNullOrWhiteSpace(outputPath))
            {
                string? outputDir = Path.GetDirectoryName(outputPath);
                if (!string.IsNullOrWhiteSpace(outputDir))
                    Directory.CreateDirectory(outputDir);

                File.WriteAllText(
                    outputPath,
                    JsonSerializer.Serialize(new { Allowed = false, Error = error }, new JsonSerializerOptions { WriteIndented = true }));
            }

            return true;
        }
    }

    private static string? ReadArg(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }

        return null;
    }
}
