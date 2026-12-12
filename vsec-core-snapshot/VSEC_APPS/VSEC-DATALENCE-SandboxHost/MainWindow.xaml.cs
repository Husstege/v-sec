using System.Windows;
using Vsec.AppBase;

namespace Vsec.Apps.DataLense.SandboxHost;

public partial class MainWindow : Window
{
    private readonly DataLenseVsecApp _app = new();

    public MainWindow()
    {
        InitializeComponent();
        Loaded += MainWindow_Loaded;
        Closed += MainWindow_Closed;
        PreviewKeyDown += MainWindow_PreviewKeyDown;
    }

    private void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        _app.Load();
        _app.Start(new VsecAppContext(
            "Sandbox",
            AppSurface,
            new SandboxIntentBroker(),
            entry => System.Diagnostics.Debug.WriteLine(entry.Message)));
    }

    private void MainWindow_Closed(object? sender, EventArgs e)
    {
        _app.Stop();
    }

    private void HostFullscreenButton_Click(object sender, RoutedEventArgs e)
    {
        SetHostFullscreen(WindowState != WindowState.Maximized);
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private void MainWindow_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key != System.Windows.Input.Key.Escape || WindowState != WindowState.Maximized)
            return;

        SetHostFullscreen(false);
        e.Handled = true;
    }

    private void SetHostFullscreen(bool enabled)
    {
        WindowState = enabled ? WindowState.Maximized : WindowState.Normal;
        HostFullscreenButton.Content = enabled ? "Normaal" : "Fullscreen";
    }

    private sealed class SandboxIntentBroker : IIntentBroker
    {
        public VsecIntentResult<TAnswer> RequestAnswer<TAnswer>(
            VsecIntent intent,
            VsecIntentContext context)
        {
            return VsecIntentResult<TAnswer>.Denied("DataLense v0.1 sandbox uses local semantic index activation.");
        }
    }
}
