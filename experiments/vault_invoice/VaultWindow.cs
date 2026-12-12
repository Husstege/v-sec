using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Mother.UI3;

// Optional invoice profile. The regular ConsumerVaultControl constructor stays available.
public sealed partial class ConsumerVaultControl
{
    private readonly Action? _invoiceSync;
    internal ConsumerVaultControl(string dropFolder, Action sync)
    {
        _kind = ConsumerVaultKind.Pc;
        _vaultRoot = dropFolder;
        _worldLabel = "Synthetische facturen";
        _backupRoot = _catalogPath = "";
        _invoiceSync = sync;
        Content = VisibleFolderWorkflowStrip();
    }
}

public static class VaultWindow
{
    [STAThread]
    public static int Main(string[] args)
    {
        var job = InvoiceSync.Load(args[0], args[1]);
        bool auto = args.Contains("--software-click");
        var app = new Application();
        app.Resources["SecondaryButton"] = new Style(typeof(Button));
        var window = new Window { Title = "VSEC Vault | Factuurproef", Width = 700, Height = 395,
            WindowStartupLocation = WindowStartupLocation.CenterScreen, Topmost = !auto };
        var layout = new StackPanel { Margin = new Thickness(22) };
        layout.Children.Add(new TextBlock { Text = "Factuur 427 importeren", FontSize = 24, FontWeight = FontWeights.SemiBold });
        layout.Children.Add(new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,10,0,10),
            Text = "Kopieer factuur-427.json vanuit de voorbeeldmap naar de kluismap. Houd Ctrl ingedrukt tijdens het slepen. De 31 controlefacturen staan al in de kluismap." });
        var source = new Button { Content = "Toon voorbeeldfactuur", HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(12,6,12,6), Margin = new Thickness(0,0,0,10) };
        source.Click += (_, _) => Process.Start(new ProcessStartInfo("explorer.exe",
            "/select,\"" + Path.Combine(job.Root, "operator", "factuur-427.json") + "\"") { UseShellExecute = true });
        layout.Children.Add(source);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        bool success = false;
        bool started = false;
        var vault = new ConsumerVaultControl(job.Drop, () =>
        {
            if (started) return;
            if (!File.Exists(Path.Combine(job.Drop, "factuur-427.json")) && !auto)
            {
                status.Text = "Factuur 427 ontbreekt nog in de kluismap.";
                return;
            }
            started = true;
            try { job.Import(); success = true; }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); }
            window.Close();
        });
        layout.Children.Add(vault);
        layout.Children.Add(status);
        window.Content = layout;
        if (auto)
        {
            window.ShowActivated = false;
            window.ShowInTaskbar = false;
            window.Opacity = 0;
            window.ContentRendered += (_, _) => window.Dispatcher.BeginInvoke(new Action(() =>
                FindSync(vault).RaiseEvent(new RoutedEventArgs(Button.ClickEvent))));
        }
        app.Run(window);
        return success ? 0 : 1;
    }

    private static Button FindSync(DependencyObject root)
    {
        IEnumerable<Button> All(DependencyObject parent)
        {
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); ++i)
            {
                var child = VisualTreeHelper.GetChild(parent, i);
                if (child is Button b) yield return b;
                foreach (var nested in All(child)) yield return nested;
            }
        }
        return All(root).Single(b => Equals(b.Content, "Sync nieuwe bestanden"));
    }
}
