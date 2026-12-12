using System.Windows.Controls;
using Vsec.AppBase;

namespace Vsec.Apps.DataLense;

public sealed class DataLenseVsecApp : VsecAppBase
{
    public static readonly VsecAppManifest StaticManifest = new(
        "vsec.apps.datalense",
        "VSEC-DataLense",
        new Version(0, 1, 0),
        [VsecAppCapability.Read, VsecAppCapability.Display],
        ["QueryAggregate", "RefuseRawExport"],
        VsecUiMode.Fullscreen);

    public DataLenseVsecApp() : base(StaticManifest)
    {
    }

    public DataLenseVsecAppControl? ActiveControl { get; private set; }

    protected override void OnStart()
    {
        var control = new DataLenseVsecAppControl();
        ActiveControl = control;

        if (Context.AppSurface is ContentControl contentControl)
        {
            contentControl.Content = control;
            return;
        }

        if (Context.AppSurface is Panel panel)
        {
            panel.Children.Clear();
            panel.Children.Add(control);
            return;
        }

        throw new VsecAppLoadException("VSEC-DataLense requires a WPF ContentControl or Panel app-surface.");
    }

    protected override void OnStop()
    {
        if (Context.AppSurface is ContentControl contentControl
            && ReferenceEquals(contentControl.Content, ActiveControl))
        {
            contentControl.Content = null;
        }
        else if (Context.AppSurface is Panel panel && ActiveControl != null)
        {
            panel.Children.Remove(ActiveControl);
        }

        ActiveControl = null;
    }
}
