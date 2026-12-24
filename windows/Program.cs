using System;
using System.Drawing;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace Perimeter;

sealed partial class Program
{
    static readonly bool Portable = File.Exists(Path.Combine(AppContext.BaseDirectory,"Perimeter.portable"));
    readonly Storage store = new(Portable ? Path.Combine(AppContext.BaseDirectory,"Data") :
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PerimeterReports"));
    readonly Forms.ToolStripMenuItem muted = new("Mute notifications") { CheckOnClick = true };
    readonly Dashboard window = new();
    readonly Forms.NotifyIcon icon = new() { Icon = LoadTrayIcon(), Text = "Perimeter" };
    internal static Icon LoadTrayIcon()
    {
        using var stream=Application.GetResourceStream(new Uri("Perimeter.ico",UriKind.Relative)).Stream;
        return new Icon(stream,16,16);
    }
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(20) };
    readonly Application app;
    Journal journal = new();
    Journal? demo;
    Settings? config;
    Router? router;
    CancellationTokenSource active = new();
    bool paused, exiting, busy;
    int failures;
    string footer = "No router connected";
    string? storageWarning;

    [STAThread]
    public static int Main(string[] args)
    {
        if (Array.IndexOf(args,"--probe-child")>=0) return 0;
        if (Array.IndexOf(args,"--check-service")>=0) return Checks.VerifyLiveService().GetAwaiter().GetResult();
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        if (Array.IndexOf(args,"--self-test")>=0) return Checks.Run();
        if (Array.IndexOf(args,"--check-health")>=0) return WindowsSensor.CheckHealth();
        bool quiet = Array.IndexOf(args,"--quiet")>=0;
        using var gate = new Mutex(true,@"Local\OpenWrtPerimeterReports",out bool first);
        if (!first)
        {
            if(quiet)return 2;
            MessageBox.Show("Perimeter is running. Open it from the notification area.","Perimeter");
            return 0;
        }
        var program = new Program(app);
        BindNotifications(program.store,program.window,program.muted,quiet);
        if(Portable && Array.IndexOf(args,"--verify-start")>=0)
            program.verifyUntil=DateTimeOffset.UtcNow.AddMinutes(4);
        program.Start(Array.IndexOf(args,"--tray")>=0,quiet);
        if(!quiet && Array.IndexOf(args,"--review-settings")>=0){
            program.window.Page(3);
            program.Open();
        }
        return app.Run();
    }

    Program(Application application)
    {
        app=application;
        var menu=new Forms.ContextMenuStrip();
        menu.Items.Add("Open report",null,(_,_)=>Open());
        menu.Items.Add(muted);
        var test=menu.Items.Add("Test notification",null,(_,_)=>TestToast());
        muted.CheckedChanged+=(_,_)=>{
            icon.Text=muted.Checked?"Perimeter · Notifications muted":"Perimeter";
            test.Enabled=!muted.Checked;
        };
        const string runKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string entry = "OpenWrtPerimeterReports";
        var startup = new Forms.ToolStripMenuItem("Start with Windows");
        menu.Items.Add(startup);
        menu.Opening += (_,_) => {
            using var key=Registry.CurrentUser.OpenSubKey(runKey);
            startup.Checked=key?.GetValue(entry) is string;
        };
        startup.Click += (_,_) => {
            try
            {
                using var key=Registry.CurrentUser.CreateSubKey(runKey);
                if(startup.Checked)key.DeleteValue(entry,false);
                else key.SetValue(entry, $"\"{Environment.ProcessPath}\" --tray");
            }
            catch(Exception ex) when(ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            { MessageBox.Show("Windows did not allow the startup change.","Perimeter"); }
        };
        menu.Items.Add("Exit",null,(_,_)=>Exit());
        icon.ContextMenuStrip=menu;
        icon.MouseClick+=(_,e)=>{ if(e.Button==Forms.MouseButtons.Left) Open(); };
        icon.BalloonTipClicked+=(_,_)=>{Open();window.Page(toastPage,toastId);};
        window.Closing+=(_,e)=>{ if(!exiting){ e.Cancel=true; window.Hide(); } };
        window.Configure=Configure;
        window.Check=()=> { paused=false; _=Poll(); };
        window.Notify=TestToast;
        window.Preview=()=> {
            if(config!=null)return;
            demo=demo==null ? Dashboard.Example(DateTimeOffset.Now) : null;
            sampleLocal=demo==null?null:EndpointHistory.Sample(DateTimeOffset.UtcNow);
            Render();
            window.Page(0);
        };
        BindLocal();
        timer.Tick+=async (_,_)=>await Poll();
    }

    sealed record NotificationSettings(bool Muted);

    internal static bool StartMuted(Storage store,bool quiet) =>
        quiet || store.Read<NotificationSettings>("notifications")?.Muted==true;

    internal static void BindNotifications(Storage store,Dashboard window,Forms.ToolStripMenuItem muted,bool quiet)
    {
        // Apply startup overrides before subscribing to user changes.
        try { muted.Checked=StartMuted(store,quiet); }
        catch(Exception e) when(StorageError(e) || e is InvalidDataException)
        {
            muted.Checked=true;
            window.NotificationWarning.Text="Could not read your preference. Notifications started muted.";
        }
        window.ShowNotifications(!muted.Checked);
        window.Notifications.Click+=(_,_)=>muted.Checked=window.Notifications.IsChecked!=true;
        muted.CheckedChanged+=(_,_)=>{
            window.ShowNotifications(!muted.Checked);
            try
            {
                store.Write("notifications",new NotificationSettings(muted.Checked));
                window.NotificationWarning.Text="";
            }
            catch(Exception e) when(StorageError(e))
            {
                window.NotificationWarning.Text="Could not save this change. It applies until you exit.";
            }
        };
    }

    void Start(bool tray,bool quiet)
    {
        icon.Visible=true;
        try
        {
            config=store.Read<Settings>("account");
            if(config!=null)
            {
                router=new Router(config);
                var history=store.Read<Journal>("journal");
                journal=history?.Source==config.Address ? history : new Journal {Source=config.Address};
                footer="Checking router…";
                if(journal.Last!=null && journal.LastSeen < DateTimeOffset.UtcNow.AddMinutes(-7))
                    journal.Fault ??= "Checking a saved report. Waiting for fresh data.";
            }
        }
        catch(Exception ex) when (StorageError(ex) || ex is PairingException)
        {
            storageWarning="Saved data unavailable. Reconnect under Router.";
        }
        StartLocal();
        Render();
        window.Page(config==null || options.Enabled?0:1);
        if(!quiet && (!tray || (router==null && !options.Enabled) || storageWarning!=null || localError!=null)) Open();
        timer.Start();
        _=Poll();
    }

    static bool StorageError(Exception ex) => ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException;
    void Render()
    {
        var now=DateTimeOffset.UtcNow;
        window.Display(demo ?? journal,demo!=null,
            demo!=null ? "Sample data only · live Windows checks, if enabled, continue separately" : storageWarning ?? footer,now);
        window.DisplayLocal(sampleLocal??local,options,demo??journal,demo!=null,localError,now);
        if(config!=null && demo==null)window.SourceLabel.Text=$"{config.Address} · {config.Username}";
    }
    void Open() { window.Show(); window.WindowState = WindowState.Normal; window.Activate(); }
    void Exit()
    {
        exiting=true;
        StopLocal();
        timer.Stop();
        active.Cancel();
        router?.Dispose();
        icon.Visible=false;
        icon.Icon?.Dispose();
        icon.Dispose();
        app.Shutdown();
    }

    void Toast(Notice? n,int page=1,Guid? id=null)
    {
        if(n==null || exiting || muted.Checked)return;
        toastPage=page;
        toastId=id;
        icon.ShowBalloonTip(8000,n.Title,n.Message,n.Warning ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
    }
    void TestToast()=>Toast(new("Perimeter · Test notification","Windows notifications are connected.",false),3);

    async void Configure()
    {
        var dialog=new Pairing(window,config);
        if(dialog.ShowDialog()!=true)return;
        if(dialog.Forget)
        {
            try { store.Forget(); }
            catch(Exception ex) when (StorageError(ex)) {MessageBox.Show(window,"Could not remove saved data.");return;}
            Disconnect();
            Render();
            return;
        }
        var next=dialog.Result!;
        var proposed=new Router(next);
        bool installed=false;
        window.IsEnabled=false;
        try
        {
            var report=await proposed.Fetch(active.Token);
            if(exiting)return;
            var fresh=new Journal{ Source=next.Address };
            fresh.Accept(report,DateTimeOffset.UtcNow);
            store.Write("journal",fresh);
            store.Write("account",next);
            Disconnect();
            router=proposed;
            installed=true;
            config=next;
            journal=fresh;
            footer="Connected · checking every 20 seconds";
            Render();
            window.Page(1);
        }
        catch(Exception ex) when(!exiting)
        {
            MessageBox.Show(window, ex is PairingException ? ex.Message :
                "Could not verify and save the router report. Check HTTPS, rpcd, the monitor and local storage.","Connection failed");
        }
        catch(Exception) when(exiting) { }
        finally { if(!installed)proposed.Dispose();window.IsEnabled=true; }
    }

    void Disconnect()
    {
        active.Cancel();
        active.Dispose();
        active=new();
        router?.Dispose();
        router=null;
        paused=busy=false;
        config=null;
        demo=null;
        sampleLocal=null;
        journal=new();
        failures=0;
        footer="No router connected";
        storageWarning=null;
    }

    async Task Poll()
    {
        if(busy || paused || options.RouterPaused || router==null || exiting)return;
        var token=active.Token;
        busy=true;
        Notice? notice=null;
        bool save=false;
        try
        {
            var report=await router.Fetch(token);
            if(token.IsCancellationRequested || options.RouterPaused)return;
            failures=0;
            save=journal.Last?.Latest.At!=report.Latest.At || journal.Last.Cloud!=report.Cloud ||
                journal.Last.ReviewedAt!=report.ReviewedAt || journal.Fault!=null ||
                journal.Last.StreamID!=report.StreamID || journal.Last.Sequence!=report.Sequence;
            notice=journal.Accept(report,DateTimeOffset.UtcNow);
            footer=$"Checked {DateTime.Now:T}   ·   Polling every 20 s";
        }
        catch(Exception e)
        {
            if(token.IsCancellationRequested || options.RouterPaused)return;
            paused=e is PairingException;
            footer=paused ? "Checks paused · verify settings before retrying" : "No fresh report · retrying in 20 s";
            if(paused || ++failures>=2)
                notice=journal.Failed(paused ? e.Message :
                    e is HttpRequestException or TaskCanceledException ? "No response from the router." :
                    "The status file is unavailable or invalid. Check the monitor and clock.",DateTimeOffset.UtcNow);
        }
        finally { if(!token.IsCancellationRequested)busy=false; }
        if(save || notice!=null)
        {
            try {store.Write("journal",journal);storageWarning=null;}
            catch(Exception e) when(StorageError(e)) {storageWarning="Unable to save report history.";}
        }
        Render();
        Toast(notice);
    }
}
