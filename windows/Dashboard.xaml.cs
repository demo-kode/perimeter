using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace Perimeter;

public partial class Dashboard : Window
{
    internal Action? Configure, Check, Notify, Preview;
    Brush Teal => (Brush)Resources["Accent"];
    Brush Amber => (Brush)Resources["Warning"];
    Brush Muted => (Brush)Resources["Secondary"];
    Reading[] chart = [];

    public Dashboard()
    {
        SetDarkTheme(this);
        InitializeComponent();
        Plot.SizeChanged += (_,_) => Draw();
    }
    void ConnectClick(object sender,RoutedEventArgs e) => Configure?.Invoke();
    void RefreshClick(object sender,RoutedEventArgs e) => Check?.Invoke();
    void ToastClick(object sender,RoutedEventArgs e) => Notify?.Invoke();
    void SampleClick(object sender,RoutedEventArgs e) => Preview?.Invoke();

    static void SetDarkTheme(Window window)
    {
#if NET8_0
        // The offline SDK 8 build runs on the .NET 10 Windows Desktop runtime.
        var property = typeof(Window).GetProperty("ThemeMode");
        if (property?.PropertyType.GetProperty("Dark")?.GetValue(null) is { } dark)
            property.SetValue(window,dark);
#else
        // WPF marks programmatic ThemeMode access as experimental in .NET 10.
#pragma warning disable WPF0001
        window.ThemeMode=System.Windows.ThemeMode.Dark;
#pragma warning restore WPF0001
#endif
    }

    internal void StyleDialog(Window dialog)
    {
        SetDarkTheme(dialog);
        dialog.Background=Background;
        dialog.Foreground=Foreground;
        dialog.Resources[typeof(Button)]=FindResource(typeof(Button));
    }

    internal void Display(Journal j, bool demo, string message, DateTimeOffset now)
    {
        var latest = j.Last?.Latest;
        var readings = j.Rows.Where(x => x.At > now.AddDays(-7)).ToList();
        chart = readings.Where(x => x.At > now.AddDays(-1)).ToArray();
        SourceLabel.Text = j.Source;
        SourceLabel.Visibility = ShowIf(!demo && j.Source != "");
        ReadingsPanel.Visibility = ShowIf(demo || j.Source != "");
        Connect.Content = j.Source == "" ? "Connect router" : "Router settings";
        Connect.Visibility = ShowIf(!demo);
        Connect.Style = j.Source == "" ? (Style)FindResource("Primary") : (Style)FindResource(typeof(Button));
        Sample.Visibility = demo || j.Source == "" ? Visibility.Visible : Visibility.Collapsed;
        Sample.Content = demo ? "Exit preview" : "Preview sample";
        Refresh.Visibility = ShowIf(!demo && j.Source != "");
        Headline.Text = demo ? "Sample report" : j.Fault != null ? "Reporting interrupted" :
            j.Source == "" ? "Connect your OpenWrt router" : latest?.Label ?? "Connecting…";
        Dot.Fill = j.Fault != null || latest?.Alert == true ? Amber : latest?.State == "normal" ? Teal : Muted;
        string when = latest == null ? "" : "Latest report  " + Local(latest.At);
        if(j.Last is { Schema: 2 } status)
        {
            when += "    ·    Heartbeat  " + status.Heartbeat.ToLocalTime().ToString("HH:mm:ss");
            if(status.DNS=="ok" || j.Fault!=null) when += "    ·    " + Report.Describe(status.DNS);
            if(status.DNS!="ok" || status.JournalOK==false)
            {
                Dot.Fill=Amber;
                if(!demo && j.Fault==null) Headline.Text=status.DNS=="ok" ? "Event storage unavailable" : Report.Describe(status.DNS);
            }
        }
        Detail.Text = demo ? "Simulated traffic   ·   Five-minute totals" :
            j.Fault != null ? j.Fault + "  " + when :
            latest == null ? (j.Source=="" ? "Use a read-only reporting account. Choose Preview sample to explore without connecting." : "Waiting for the first report") :
            when + "    ·    " + (latest.Window ? "Five-minute totals" : "Waiting for a full window");
        Footer.Text = message;
        var counts = latest?.Window == true ? latest.Counts : null;
        Denied.Text = counts?.Drops.ToString("N0") ?? "—";
        Packets.Text = counts?.NewPackets.ToString("N0") ?? "—";
        Upload.Text = counts?.UploadMiB.ToString("N0") ?? "—";
        int total=chart.Count(x => x.Alert)+j.Events.Count(x=>x.At>now.AddDays(-1) && x.Warning);
        Warnings.Text = chart.Length == 0 && total==0 ? "—" : total.ToString();
        Warnings.Foreground = total>0 ? Amber : Teal;
        ChartSummary.Text = chart.Length == 0 ? "No samples" :
            $"{chart.Sum(x => (decimal)x.Counts.UploadMiB):N0} MiB observed   ·   {chart.Length} window{(chart.Length==1 ? "" : "s")}";
        EmptyPlot.Visibility = chart.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        chartEnd = now;
        Draw();
        Alerts.Children.Clear();
        var traffic = readings.Where(r => r.Alert).Select(r => new ServiceEvent(r.At,r.Label,
            $"{r.Counts.Drops:N0} denied   ·   {r.Counts.NewPackets:N0} new   ·   {r.Counts.UploadMiB:N0} MiB"));
        foreach (var row in traffic.Concat(j.Events).Where(x=>x.At>=now.AddDays(-7)).OrderByDescending(x=>x.At).Take(100))
        {
            var title = new TextBlock { Text = row.Title, FontWeight = FontWeights.SemiBold };
            var info = new TextBlock { Text = $"{Local(row.At)}   ·   {row.Message}",
                FontSize = 12, Foreground = Muted, TextWrapping = TextWrapping.Wrap };
            Alerts.Children.Add(new Border { BorderBrush = Amber, BorderThickness = new Thickness(3,0,0,0),
                Padding = new Thickness(10,0,0,0), Margin = new Thickness(0,2,0,12),
                Child = new StackPanel { Children = { title,info } } });
        }
        if (Alerts.Children.Count == 0) Alerts.Children.Add(new TextBlock {
            Text = latest == null ? "No readings yet." : "No alerts in the recorded windows.", Foreground = Muted });
        ReviewStatus.Text = j.Last == null ? "No report" : "ChatGPT plan · " + j.Last.Cloud;
        ReviewText.Text = string.IsNullOrEmpty(j.Last?.Review)
            ? "Router assessments appear here. Optional Windows reviews are separate and appear under This PC."
            : (j.Last.ReviewedAt is DateTimeOffset t ? Local(t) + "\n" : "") + j.Last.Review;
    }

    DateTimeOffset chartEnd;
    static string Local(DateTimeOffset t) => t.ToLocalTime().ToString("MMM d, HH:mm");
    void Draw()
    {
        Plot.Children.Clear();
        var w = Plot.ActualWidth;
        var h = Plot.ActualHeight;
        if (w < 10 || h < 10 || chart.Length == 0) return;
        for (int i=0;i<4;i++)
        {
            double y = (h-1)*i/3;
            Plot.Children.Add(new Line { X2=w,Y1=y,Y2=y,Stroke=(Brush)Resources["Line"] });
        }
        double max = Math.Max(1,chart.Max(r => (double)r.Counts.UploadMiB));
        foreach (var row in chart)
        {
            double height = Math.Max(row.Alert ? 7 : 2, (h-3)*row.Counts.UploadMiB/max);
            var bar = new Rectangle { Width = Math.Max(1,w/288-.5),Height = height,Fill = row.Alert ? Amber : Teal,
                ToolTip = $"{Local(row.At)}   ·   {row.Counts.UploadMiB:N0} MiB   ·   {row.Label}" };
            Canvas.SetLeft(bar,Math.Clamp((1-(chartEnd-row.At).TotalDays)*w - bar.Width,0,w-bar.Width));
            Canvas.SetTop(bar,h-height);
            Plot.Children.Add(bar);
        }
    }

    internal static Journal Example(DateTimeOffset now)
    {
        Journal j = new();
        Random random = new(42);
        for (int i=287;i>=0;i--)
        {
            bool high = i is 9 or 10 or 11 or 68 or 166;
            var volume = (ulong)(10+random.Next(20)+Math.Pow(Math.Sin(i/19.0),4)*48+random.Next(12));
            j.Rows.Add(new(now.AddMinutes(-5*i), i == 9 ? "sustained outbound spike" : high ? "local" : "normal",
                new((ulong)random.Next(14,62), (ulong)random.Next(48,168), high ? 150+volume : volume)));
        }
        j.Last = new(j.Rows.Last(),[],"review complete",
            "Uploads rose for several windows. A scheduled backup could explain the increase. Check the backup schedule before treating this as an incident.",now.AddMinutes(-44));
        return j;
    }
}
