using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Perimeter;

// Offline checks invoked with --self-test. No tray icon, live login or outbound request.
internal static class Checks
{
    static int count;
    static void Assert(bool value, string test)
    {
        if(!value) throw new Exception(test);
        count++;
    }
    static void Rejected(Action action,string name)
    {
        try {action();}
        catch(Exception e) when (e is InvalidDataException or PairingException or JsonException) {count++;return;}
        throw new Exception(name);
    }
    static readonly DateTimeOffset Now=DateTimeOffset.UtcNow;
    static Report Sample(string state,int minutes=0) =>
        new(new(Now.AddMinutes(minutes),state,new(21,54,39)),null,"disabled","",null);

    sealed class Fake(string username="perimeter-report") : HttpMessageHandler
    {
        internal int Calls;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken ct)
        {
            Calls++;
            Assert(req.RequestUri!.AbsoluteUri=="https://192.168.40.1/ubus","target");
            string body=await req.Content!.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc=JsonDocument.Parse(body);
            JsonElement args=doc.RootElement.GetProperty("params");
            string reply;
            if(Calls is 1 or 4)
            {
                Assert(args[1].GetString()=="session" && args[2].GetString()=="login" &&
                    args[3].GetProperty("username").GetString()==username,"dedicated user");
                reply=@"{""result"":[0,{""ubus_rpc_session"":""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""}]}";
            }
            else
            {
                Assert(args[1].GetString()=="file" && args[2].GetString()=="read" &&
                    args[3].GetProperty("path").GetString()=="/var/run/perimeter-review/public/status.json" &&
                    !body.Contains("secret"),"read only");
                reply=Calls==3 ? @"{""error"":{""code"":-32002}}" :
                    JsonSerializer.Serialize(new {result = new object[]{0,new { data=JsonSerializer.Serialize(Sample("normal")) }}});
            }
            return new(HttpStatusCode.OK){Content=new StringContent(reply)};
        }
    }

    // Run as the enrolled user with the tray disconnected. No settings or history accessed.
    internal static async Task<int> VerifyLiveService()
    {
        using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var matched=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        System.Diagnostics.Process? child=null;
        try {
            var receiver=ProcessStartClient.ReceiveAsync(()=>{
                child=System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!){
                    UseShellExecute=false,CreateNoWindow=true,Arguments="--probe-child"
                }) ?? throw new InvalidOperationException();
            },(pid,name)=>{
                if(child?.Id==pid && name.Equals(Path.GetFileName(Environment.ProcessPath),StringComparison.OrdinalIgnoreCase))
                    matched.TrySetResult();
            },stop.Token);
            await Task.WhenAny(receiver,matched.Task);
            stop.Cancel();
            try { await receiver; } catch(OperationCanceledException) when(stop.IsCancellationRequested){ }
            return matched.Task.IsCompletedSuccessfully ? 0 : 1;
        } catch(Exception){return 1;}
        finally {child?.Dispose();}
    }

    static async Task CheckProcessStarts()
    {
        foreach(string[] args in new string[][] { [], ["--tray","--verify-start"], ["--quiet"], ["--live-process-starts=no"] }) {
            var normal=new ProcessStartOptIn(args);
            Assert(!normal.Take() && !normal.Take(),"snapshot default across sensor restarts");
        }
        var optIn=new ProcessStartOptIn(["--live-process-starts","--live-process-starts"]);
        Assert(optIn.Take() && !optIn.Take(),"explicit service attempt only once per app launch");
        byte[] ready=new byte[8];
        byte[] frame=[42,0,0,0,7,0,0,0,97,112,112,46,101,120,101];
        int starts=0, launches=0;
        Task Read(byte[] bytes,CancellationToken ct=default) =>
            ProcessStartClient.ReadFramesAsync(new MemoryStream(bytes),()=>starts++,
                (pid,name)=>{Assert(pid==42 && name=="app.exe","service event");launches++;},ct);
        try {await Read([..ready,..ready,..frame]);throw new Exception("missing pipe EOF");}
        catch(EndOfStreamException){ Assert(starts==1 && launches==1,"ready and heartbeat"); }
        byte[][] invalid=[
            frame, [..ready,1,0,0,0,1,4,0,0], [..ready,0,0,0,0,1,0,0,0,65],
            [..ready,1,0,0,0,1,0,0,0,255], [..ready,1,0,0,0,1,0,0,0,92],
            [..ready,1,0,0,0,1,0,0,0,10], [..ready,1,0,0,0,2,0,0,0,46,46]
        ];
        foreach(byte[] bytes in invalid){
            try {await Read(bytes);throw new Exception("invalid pipe input accepted");}
            catch(Exception e) when(e is InvalidDataException or DecoderFallbackException){
                Assert(launches==1,"malformed event rejected");
            }
        }
        try {await Read([..ready,1,0,0,0,2,0,0,0,65]);throw new Exception("truncated event accepted");}
        catch(EndOfStreamException){ Assert(launches==1,"incomplete event discarded"); }
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));
        string name="Perimeter.Test."+Guid.NewGuid().ToString("N");
        using var server=new NamedPipeServerStream(name,PipeDirection.Out,1,PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        using var client=new NamedPipeClientStream(".",name,PipeDirection.In,PipeOptions.Asynchronous,
            System.Security.Principal.TokenImpersonationLevel.Anonymous);
        var pending=server.WaitForConnectionAsync(timeout.Token);
        await client.ConnectAsync(1000,timeout.Token);
        await pending;
        try { ProcessStartClient.VerifyServer(client.SafePipeHandle);throw new Exception("fake server trusted"); }
        catch(UnauthorizedAccessException){ Assert(true,"wrong service PID rejected"); }
        catch(System.ComponentModel.Win32Exception e) when(e.NativeErrorCode==1060){
            Assert(true,"unregistered pipe server rejected");
        }
        using var stop=new CancellationTokenSource();
        var blocked=ProcessStartClient.ReadFramesAsync(client,()=>starts++,(_,_)=>launches++,stop.Token);
        stop.Cancel();
        try { await blocked.WaitAsync(timeout.Token);throw new Exception("cancelled reader still active"); }
        catch(OperationCanceledException) when(!timeout.IsCancellationRequested){Assert(true,"reader cancellation");}
    }

    public static int Run()
    {
        Directory.CreateDirectory(".artifacts");
        try
        {
            using var resource=typeof(Checks).Assembly.GetManifestResourceStream("reports.json")!;
            using var examples=JsonDocument.Parse(resource);
            var clock=DateTimeOffset.Parse("2026-12-21T13:00:45Z");
            Report Example(string key)=>Report.Parse(examples.RootElement.GetProperty(key).GetRawText(),clock);
            var events=new Journal();
            Assert(events.Accept(Example("normal"),clock.AddSeconds(-45))==null,"first heartbeat");
            Assert(events.Accept(Example("dns"),clock.AddSeconds(-43))?.Title=="DNS settings changed","DNS alert");
            Assert(events.Accept(Example("dns"),clock.AddSeconds(-23))==null,"no replay");
            Assert(events.Accept(Example("stale"),clock)?.Warning==true,"heartbeat outage");
            events.Accept(Example("reboot"),clock);
            Assert(events.Events.Exists(e=>e.Title=="Router restarted"),"reboot");
            Assert(events.Accept(Example("dropped"),clock)?.Title=="Event history gap","missed events");
            Assert(events.Accept(Example("reboot"),clock)?.Warning==true,"old sequence");
            Assert(events.Last?.Sequence==2,"retained newer state");
            Assert(events.Accept(Example("dns"),clock)==null && events.Last?.BootID=="boot-b","retired stream");
            var resumed=new Journal();
            Assert(resumed.Accept(Example("dns") with {Heartbeat=clock.AddHours(1),Latest=Example("normal").Latest with {At=clock.AddHours(1)}},clock.AddHours(1))?.Title=="Earlier router events","resume summary");
            var simultaneous=new Journal();
            var problem=Example("dns") with {Latest=Example("dns").Latest with {State="telemetry unavailable"}};
            Assert(simultaneous.Accept(problem,clock.AddSeconds(-43))?.Title=="DNS settings changed" && simultaneous.Fault!=null,"concurrent failures");
            var j=new Journal();
            var healthy=Sample("normal");
            Assert(j.Accept(healthy,Now)==null,"normal");
            var alert=Sample("local",5);
            Assert(j.Accept(alert,Now.AddMinutes(5))?.Warning==true,"new alert");
            Assert(j.Accept(alert,Now.AddMinutes(5))==null && j.Rows.Count==2,"dedup");
            Assert(j.Accept(Sample("local",10),Now.AddMinutes(10))==null,"cooldown");
            Assert(j.Accept(Sample("sustained outbound spike",15),Now.AddMinutes(15))!=null,"escalation");
            Assert(j.Accept(Sample("normal",15),Now.AddMinutes(23))!=null,"stale");
            Assert(j.Accept(Sample("normal",15),Now.AddMinutes(24))==null,"outage dedup");
            Assert(j.Accept(Sample("normal",25),Now.AddMinutes(25))?.Warning==false,"recovery");
            Assert(j.Accept(Sample("telemetry unavailable",30),Now.AddMinutes(30))!=null,"collector failed");
            Assert(j.Events.Count==3 && j.Events[1].Title=="Router reporting restored","incident history");
            var weekly=new Journal();
            weekly.Accept(Sample("local",-8*1440),Now.AddDays(-8));
            weekly.Failed("test",Now.AddDays(-8));
            weekly.Accept(healthy,Now);
            Assert(weekly.Rows.Count==1 && weekly.Events.Count==1,"seven day expiry");
            Assert(new Journal().Accept(healthy with {Cloud="ChatGPT request failed"},Now)!=null,"review error");
            Assert(new Journal().Accept(healthy with {Alerts=[Sample("local",-3).Latest]},Now)!=null,"missed event");
            Assert(new Journal().Accept(healthy with {Alerts=[Sample("local",-15).Latest]},Now)==null,"old event");
            Rejected(()=>Report.Parse("{}",Now),"empty");
            Rejected(()=>Report.Parse(JsonSerializer.Serialize(healthy).Replace("\"Drops\"","\"Other\""),Now),"missing counter");
            Rejected(()=>Report.Parse(JsonSerializer.Serialize(Sample("normal",15)),Now),"future");
            Rejected(()=>Report.Parse(JsonSerializer.Serialize(Sample("injected")),Now),"state");
            string pin=new('B',64);
            Rejected(()=>Router.Validate("8.8.8.8",pin,"secret"),"external target");
            Rejected(()=>Router.Validate("192.168.40.1","", "secret"),"missing pin");
            Assert(!Router.Matches(null,pin),"missing cert");
            using var key=RSA.Create(2048);
            var certRequest=new CertificateRequest("CN=offline-check",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            using var cert=certRequest.CreateSelfSigned(Now.AddHours(-1),Now.AddHours(1));
            Assert(Router.Matches(cert,cert.GetCertHashString(HashAlgorithmName.SHA256)),"matching pin");
            Assert(!Router.Matches(cert,pin),"wrong pin");
            using var expired=certRequest.CreateSelfSigned(Now.AddDays(-2),Now.AddDays(-1));
            Assert(!Router.Matches(expired,expired.GetCertHashString(HashAlgorithmName.SHA256)),"expired certificate");
            var fake=new Fake();
            using var router=new Router(new("192.168.40.1",pin,"secret"),fake);
            Task.Run(async ()=>{
                await router.Fetch(default);
                await router.Fetch(default);
            }).GetAwaiter().GetResult();
            Assert(fake.Calls==5,"session renewal");

            var store=new Storage(Path.GetFullPath(".artifacts/test-store"));
            store.Write("account",new Settings("192.168.40.1",pin,"synthetic-secret"));
            Assert(!Encoding.UTF8.GetString(File.ReadAllBytes(".artifacts/test-store/account")).Contains("synthetic-secret"),"protection");
            Assert(store.Read<Settings>("account")?.Password=="synthetic-secret","decrypt");
            store.Write("journal",j);
            Assert(store.Read<Journal>("journal")?.Rows.Count==j.Rows.Count,"journal round trip");
            Assert(store.Read<Journal>("journal")?.Events.Count==3,"incident history persisted");
            CheckWindows(store);
            CheckValidation(pin);
            Task.Run(CheckProcessStarts).GetAwaiter().GetResult();
            store.Forget();
            Assert(store.Read<Settings>("account")==null,"forget");

            var window=new Dashboard();
            using var mute=new System.Windows.Forms.ToolStripMenuItem { CheckOnClick=true };
            Program.BindNotifications(store,window,mute,true);
            Assert(mute.Checked && window.Notifications.IsChecked==false && !window.TestNotification.IsEnabled,
                "quiet starts muted");
            window.Notifications.IsChecked=true;
            window.Notifications.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
            Assert(!mute.Checked && window.TestNotification.IsEnabled && !Program.StartMuted(store,false),
                "settings enables tray notifications");
            mute.PerformClick();
            Assert(window.Notifications.IsChecked==false && !window.TestNotification.IsEnabled && Program.StartMuted(store,false),
                "tray mute updates settings and persists");
            mute.PerformClick();
            Assert(window.Notifications.IsChecked==true && Program.StartMuted(store,true) && !Program.StartMuted(store,false),
                "quiet override preserves saved tray unmute");
            using var trayIcon=Program.LoadTrayIcon();
            Assert(trayIcon.Width==16 && window.Icon!=null,"Perimeter tray and window icons");
            var root=(FrameworkElement)window.Content;
            string[] views=["setup","sample","dns","welcome","settings","windows","details","compact","daily","health","startup","services","patches","incidents","checked"];
            foreach(var mode in views)
            {
                var sample=new Journal { Source="Offline preview" };
                sample.Accept(Example("dns"),clock.AddSeconds(-43));
                bool preview=mode is not ("setup" or "dns" or "welcome" or "settings");
                var gateway=mode=="dns"?sample:preview?Dashboard.Example(Now):new Journal();
                window.Display(gateway,preview,preview?"Sample data only":"Offline test",mode=="dns"?clock:Now);
                if(mode=="dns")Assert(window.Headline.Text=="DNS settings changed","DNS dashboard");
                var endpoint=preview?EndpointHistory.Sample(Now):new EndpointHistory();
                if(mode is "incidents" or "checked"){
                    for(int i=0;i<5;i++)endpoint.Items.Add(ReportFailure(i*20,3+i));
                    WindowsIncident.ReuseWarnings(endpoint,Now);
                    if(mode=="checked")foreach(var f in endpoint.Items.Where(x=>x.DefenderReport!=null))
                        f.Check=new(Now,true,null,Now.AddHours(-1));
                }
                window.DisplayLocal(endpoint,new(),gateway,preview,null,Now);
                window.Page(mode switch{"daily"=>2,"settings"=>3,"setup" or "sample" or "dns"=>1,_=>0});
                if(mode=="checked"){
                    window.Filter.SelectedIndex=8;
                    Assert(window.Recent.Items.Count==1 && window.What.Text.Contains("active real-time protection") &&
                        window.MonitorTitle.Text.StartsWith("1 warning") && window.Unresolved.Text=="1" &&
                        window.Opinion.Text.Contains("Reference") && window.AdvicePanel.Visibility!=Visibility.Visible,
                        "local checks keep history and references outside warnings");
                }
                if(mode=="incidents"){
                    window.Filter.SelectedIndex=1;
                    Assert(window.Recent.Items.Count==2 && window.MonitorTitle.Text.StartsWith("2 warnings") &&
                        window.Unresolved.Text=="2","one warning per incident on both pages");
                    Assert(!window.HistoryPanel.IsExpanded && window.Occurrences.Items.Count==5 &&
                        window.HistoryPanel.Header.ToString()!.Contains("25 events"),"recurrence history starts collapsed");
                    window.HistoryPanel.IsExpanded=true;
                    window.Occurrences.SelectedIndex=2;
                    Assert(window.EvidenceText.Text.Contains("Record 140") && window.Opinion.Text.Contains("Prior AI"),
                        "historical entry and shared verdict");
                    window.DisplayLocal(endpoint,new(),gateway,true,null,Now);
                    Assert(window.Occurrences.SelectedIndex==2 && window.HistoryPanel.IsExpanded,"keep expanded selection on refresh");
                    window.Page(0,endpoint.Items[^1].Id);
                    Assert(window.EvidenceText.Text.Contains("Record 180"),"notification selects exact report within incident");
                    window.Occurrences.SelectedIndex=0;
                }
                if(mode=="welcome")Assert(window.Enable.Visibility==Visibility.Visible && window.FirstRun.Visibility==Visibility.Visible &&
                    window.Activity.Visibility==Visibility.Collapsed,"first run action");
                if(mode=="settings")Assert(window.Enable.Visibility==Visibility.Collapsed && window.MonitorButton.IsEnabled,"settings toggle");
                if(mode=="details"){
                    Assert(!window.Technical.IsExpanded && window.What.Text.Contains("cannot confirm"),"plain summary first");
                    window.Technical.IsExpanded=true;
                    window.DisplayLocal(endpoint,new(),gateway,true,null,Now);
                    Assert(window.Technical.IsExpanded,"same report stays expanded");
                }
                if(mode=="compact")Assert(!window.Technical.IsExpanded,"new report collapses evidence");
                if(mode=="patches"){
                    window.Filter.SelectedIndex=4;
                    Assert(window.Recent.Items.Count==1 && window.EvidenceText.Text.Contains("CVE-2099"),"patch UI");
                    Assert(window.Raw.Visibility==Visibility.Visible,"source details button");
                    window.Technical.IsExpanded=true;
                }
                if(mode=="windows")Assert(window.Subject.Text=="ScreenConnect · PID 4321" && window.What.Text.Contains("ScreenConnect.Client.exe") &&
                    window.EvidenceText.Text.Contains("unconfirmed"),"evidence view "+window.Subject.Text+" / "+window.EvidenceText.Text+" count "+window.Recent.Items.Count);
                if(mode=="health")window.Filter.SelectedIndex=2;
                if(mode=="startup" || mode=="services"){
                    window.Filter.SelectedIndex=0;
                    window.Recent.SelectedIndex=mode=="startup"?1:2;
                    Assert(window.EvidenceText.Text.Contains("Sample"),"local names");
                    if(mode=="services")Assert(window.What.Text.Contains("Sample Backup Agent") &&
                        window.What.Text.Contains(@"C:\Example\SampleBackup.exe") &&
                        window.EvidenceText.Text.Contains(@"C:\Example\SampleBackup.exe"),"service summary and timeline");
                }
                if(mode=="daily"){
                    Assert(window.Hours.Items.Count==24 && window.Observed.Text=="16h 30m","24-hour coverage with gaps");
                    Assert(window.DayText.Text.Contains("Router"),"daily view");
                    Assert(window.InventoryRows.Items.Count==1,"startup inventory");
                    window.InventoryGroup.SelectedIndex=1;
                    Assert(window.InventoryRows.Items.Count==2,"service inventory");
                }
                int width=mode=="compact"?850:1120,height=mode=="compact"?580:870;
                root.Measure(new Size(width,height));
                root.Arrange(new Rect(0,0,width,height));
                root.UpdateLayout();
                if(mode=="compact"){
                    Assert(window.Review.TranslatePoint(new Point(0,window.Review.ActualHeight),root).Y<height-36,"review fits compact window");
                    Assert(window.Technical.TranslatePoint(new Point(0,window.Technical.ActualHeight),root).Y<height-36,"details fits compact window");
                }
                if(mode=="windows"){
                    foreach(string symbol in new[]{"remote","startup","service","health","login","shield","event"})
                        Assert(window.Resources[symbol] is Geometry g && !g.Bounds.IsEmpty,"activity icon "+symbol);
                    Assert(window.Level.Foreground==window.Resources["Warning"],"reviewer can lower a high-priority detection");
                    Assert(window.PcView.ActualWidth>1000,"PC view fills available space");
                    Assert(window.Subject.TranslatePoint(new Point(),root).X>window.Recent.TranslatePoint(new Point(),root).X+window.Recent.ActualWidth,"separate evidence column");
                }
                var bitmap=new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);
                bitmap.Render(root);
                var encoder=new PngBitmapEncoder();
                encoder.Frames.Add(BitmapFrame.Create(bitmap));
                using var output=File.Create(".artifacts/"+mode+".png");
                encoder.Save(output);
            }
            var dialog=new Window();
            window.StyleDialog(dialog);
            Assert(dialog.Background==window.Background && dialog.Foreground==window.Foreground,"consistent dialog palette");
            dialog.Close();
            var live=new EndpointHistory();
            var reference=new LogPointer("System",174,7,Now);
            live.Apply(WindowsEvents.Health("System","disk",7,2,174,Now) with {Log=reference},Now);
            window.Filter.SelectedIndex=0;
            window.DisplayLocal(live,new(Enabled:true),new(),false,null,Now);
            Assert(window.Filter.SelectedIndex==1 && window.Recent.Items.Count==0 && window.Unresolved.Text=="0",
                "pending evidence excluded from default warnings and counts");
            window.Filter.SelectedIndex=5;
            Assert(window.Level.Foreground==window.Resources["Secondary"],"pending high-priority evidence stays neutral");
            Assert(window.Recent.Items.Count==1 && window.Opinion.Text.Contains("off") &&
                window.AdvicePanel.Visibility==Visibility.Collapsed,"pending visible without warning advice");
            Assert(!window.What.Text.Contains("174") && window.EvidenceText.Text.Contains("Event 7 · Record 174") &&
                window.Raw.Visibility==Visibility.Visible,"event identifiers in technical details");
            var disk=live.Items[0];
            Assert(Program.AcceptReview(disk,ReviewFacts.From(disk),new("inspect","Check storage","Example")),"apply reviewed warning");
            window.DisplayLocal(live,new(Enabled:true),new(),false,null,Now);
            window.Filter.SelectedIndex=1;
            Assert(window.Recent.Items.Count==1 && window.Unresolved.Text=="1" && window.Opinion.Text.Contains("Check storage"),
                "only reviewed activity promotes to warnings");
            disk.Append(new(Signal.Health,Now,"Storage error","Additional evidence"));
            Assert(Program.AcceptReview(disk,ReviewFacts.From(disk),new("urgent","Check storage now","Example")),"accept urgent verdict");
            window.DisplayLocal(live,new(Enabled:true),new(),false,null,Now);
            Assert(window.Level.Foreground==window.Resources["Danger"],"reviewed urgent warning uses alert color");
            live.Minutes.AddRange([Now.ToUnixTimeSeconds()/60-1440,Now.ToUnixTimeSeconds()/60,Now.ToUnixTimeSeconds()/60+1]);
            window.DisplayLocal(live,new(Enabled:true),new(),false,null,Now);
            Assert(window.Observed.Text=="0h 01m","exclude old and future snapshots");
            var closed=EndpointHistory.Sample(Now);
            var patch=closed.Items.Find(x=>x.PatchKey!=null)!;
            patch.Closed=true;
            patch.Timeline.Add(new(Now,"Match no longer current. Remediation unconfirmed."));
            window.DisplayLocal(closed,new(),new(),true,null,Now);
            Assert(window.Filter.SelectedIndex==0,"preview starts with all activity");
            window.Filter.SelectedIndex=4;
            Assert(window.What.Text.Contains("unconfirmed") && window.Actions.Visibility==Visibility.Collapsed,"closed match explains uncertainty");
            File.WriteAllText(".artifacts/checks.txt",$"{count} checks passed and {views.Length} desktop views rendered.");
            return 0;
        }
        catch(Exception ex)
        {
            File.WriteAllText(".artifacts/checks.txt",ex.ToString());
            return 1;
        }
    }
    static void CheckValidation(string pin)
    {
        for(int i=1;i<=3;i++){
            string user="perimeter-report-pc"+i;
            var fake=new Fake(user);
            using var client=new Router(new("192.168.40.1",pin,"synthetic-"+i,user),fake);
            Task.Run(()=>client.Fetch(default)).GetAwaiter().GetResult();
            Assert(fake.Calls==2,"independent reporter session");
        }
        Rejected(()=>Router.Validate("192.168.40.1",pin,"secret","root"),"no admin account");
        var legacy=JsonSerializer.Deserialize<Settings>("""{"Address":"192.168.40.1","Fingerprint":"","Password":"test"}""");
        Assert(legacy!.Username=="perimeter-report","old account migration");

        var source=new LogPointer("System",174,7,Now);
        Assert(source.Matches("System",174,7,Now) && !source.Matches("Security",174,7,Now) &&
            !source.Matches("System",174,7,Now.AddDays(1)) && !source.Matches("System",174,41,Now),"reject reused record number");
        Assert((source with {Channel="other"}).Read().StartsWith("Original event unavailable"),"channel allowlist");
        var history=new EndpointHistory();
        history.Apply(new(Signal.Health,Now,"Storage error","Event 7","record",true,Log:source,Raw:"private-value"),Now);
        var item=history.Items[0];
        Assert(item.RawDetails.Count==1 && item.Timeline[0].Log==source,"raw source reference");
        var data=JsonSerializer.Serialize(history);
        Assert(!data.Contains("private-value") && JsonSerializer.Deserialize<EndpointHistory>(data)!.Items[0].Timeline[0].Log==source,"only pointer on disk");
        item.Title="secret-title";
        item.LocalNames.Add("secret-account");
        item.Timeline.Add(new(Now,"secret-args"));
        string prompt=AgentReview.Prompt([ReviewFacts.From(item)]);
        Assert(!prompt.Contains("private-value") && !prompt.Contains("secret") && !prompt.Contains("174"),"agent redaction");
        CheckTriage();
        EventIdentityChecks.Run();
        IncidentChecks.Run();
        CheckRecurring();
        CheckLocalHealth();
        TaskInventoryChecks.Run();
        CheckReviewContext();
        var command=AgentReview.Command(".");
        Assert(!command.UseShellExecute && command.ArgumentList.Contains("read-only") && command.ArgumentList.Contains("--ephemeral")
            && !command.Environment.ContainsKey("OPENAI_API_KEY"),"review isolation");
        history.ResetSources();
        Assert(item.RawDetails.Count==0,"discard session-only data");

        const string bulletin="""
        {"ProductTree":{"FullProductName":[{"ProductID":"10","Value":"Windows 11 Version 24H2 for x64-based Systems"}]},
         "Vulnerability":[{"CVE":"CVE-2099-00001","ProductStatuses":[{"Type":3,"ProductID":["10"]}],
         "Remediations":[{"Type":2,"SubType":"Security Update","FixedBuild":"10.0.26100.200","ProductID":["10"],"Description":{"Value":"1234567"}}]}]}
        """;
        var os=new WindowsRelease(new Version(10,0,26100,199),"24H2","x64");
        var updated=os with {Build=new Version(10,0,26100,200)};
        using var doc=JsonDocument.Parse(bulletin);
        var matches=PatchMonitor.Match(doc.RootElement,os,["1234567"]);
        Assert(matches.Count==1 && matches[0].Cves[0]=="CVE-2099-00001","known affected build and applicable KB");
        Assert(PatchMonitor.Match(doc.RootElement,updated,["1234567"]).Count==0,"fixed build excluded");
        Assert(PatchMonitor.Match(doc.RootElement,os,["1234568"]).Count==0,"wrong KB excluded");
        Assert(PatchMonitor.Match(doc.RootElement,os with {Build=new Version(10,0,26200,1)},["1234567"]).Count==0,"different build train");
        Rejected(()=>PatchMonitor.Match(doc.RootElement,os with {Architecture="ARM64"},["1234567"]),"different architecture");
        using var other=JsonDocument.Parse(bulletin.Replace("\"Type\":3","\"Type\":4"));
        Assert(PatchMonitor.Match(other.RootElement,os,["1234567"]).Count==0,"affected status required");
        var report=new PatchReport(os,matches,1,"OK");
        Assert(PatchMonitor.Reconcile(history,report,Now)!=null && PatchMonitor.Reconcile(history,report,Now)==null,"patch idempotence");
        PatchMonitor.Reconcile(history,new(os,[],0,"Incomplete"),Now);
        Assert(history.Items[0].Open,"partial catalog cannot resolve alert");
        PatchMonitor.Reconcile(history,new(updated,[],0,"OK"),Now);
        Assert(history.Items[0].Closed && !history.Items[0].Open,"patch closure");
    }

    static void CheckTriage()
    {
        using var schema=JsonDocument.Parse(AgentReview.Schema);
        var h=new EndpointHistory();
        var source=new LogPointer("Application",174,1000,Now);
        var identity=EventIdentity.Create("Application Error",image:@"C:\Private\MyPrivate.exe",pid:123456)!;
        var crash=new Observation(Signal.Health,Now,"Application crash or hang","Example","first",true,Log:source,Identity:identity);
        h.Apply(crash,Now);
        var f=h.Items[0];
        var facts=ReviewFacts.From(f);
        var prompt=AgentReview.Prompt([facts]);
        Assert(prompt.Contains("1000") && !prompt.Contains("Private") && !prompt.Contains("123456") &&
            !JsonSerializer.Serialize(h).Contains("Private"),"private subject kept local");
        Assert(Dashboard.ActivityTitle(f).Contains("MyPrivate.exe · PID 123456"),"affected app in activity");
        var repeats=new EndpointHistory();
        for(int i=1;i<=3;i++)repeats.Apply(crash with {Key="repeat"+i,High=false,
            Identity=EventIdentity.Create("Application Error",name:"Example.exe",pid:i)},Now);
        Assert(repeats.Items.Count==1 && repeats.Items[0].Pending && repeats.Items[0].Count==3,"repeat crashes across process restarts");
        repeats.Apply(crash with {High=false},Now);
        Assert(repeats.Items.Count==2,"different apps reviewed separately");
        Assert(f.Pending && !f.Warning && !Program.TakeWarning(f),"unreviewed urgent observation stays quiet");
        Assert(!new MonitoringOptions(Agent:true).ReviewEnabled,"old consent cannot start searches");
        const string answer="""{"results":[{"index":0,"verdict":"inspect","reason":"recurring","source":"https://learn.microsoft.com/en-us/windows/example"}]}""";
        string query=AgentReview.Query(facts);
        string Transcript(string q)=>JsonSerializer.Serialize(new{type="item.completed",item=new{type="web_search",query=q}})+"\n"+
            JsonSerializer.Serialize(new{type="item.completed",item=new{type="agent_message",text=answer}});
        Assert(AgentReview.ReadTranscript(Transcript("unrelated"),[facts])[0]==null,"missing lookup");
        var result=AgentReview.ReadTranscript(Transcript(query),[facts])[0]!;
        Assert(result.Verdict=="inspect","matched lookup");
        var queries=new System.Collections.Generic.HashSet<string>{query};
        Assert(AgentReview.Parse(answer.Replace("microsoft.com","microsoft.com.invalid"),[facts],queries)[0]==null,"reject unrelated source");
        Rejected(()=>AgentReview.Parse(answer,[facts,facts],queries),"missing verdict");
        Rejected(()=>AgentReview.Parse(answer.Replace("inspect","run command"),[facts],queries),"unknown verdict");
        Rejected(()=>AgentReview.Parse(answer.Replace("\"index\":0","\"index\":1"),[facts],queries),"wrong index");
        Rejected(()=>AgentReview.Parse(answer.Replace("\"index\":0","\"index\":0,\"tool\":1"),[facts],queries),"extra field");
        Assert(Program.AcceptReview(f,facts,result) && f.Warning && !f.Urgent && Program.TakeWarning(f) &&
            !Program.TakeWarning(f),"first reviewed warning exactly once");
        f.Append(crash);
        Assert(!Program.AcceptReview(f,facts,result) && !f.Warning && f.Pending,"stale result ignored");
        Assert(Program.AcceptReview(f,ReviewFacts.From(f),result with {Verdict="urgent"}) && f.Urgent &&
            Program.TakeWarning(f) && !Program.TakeWarning(f),"reviewed escalation once");
        var restored=JsonSerializer.Deserialize<EndpointHistory>(JsonSerializer.Serialize(h))!.Items[0];
        Assert(restored.Warning && !Program.TakeWarning(restored),"no restart replay");
        foreach(var verdict in new[]{"normal","insufficient"}){
            f.Append(crash);
            Assert(Program.AcceptReview(f,ReviewFacts.From(f),result with {Verdict=verdict}) &&
                !f.Pending && !f.Warning && !Program.TakeWarning(f),"quiet "+verdict);
        }
        f.Decision="Expected";
        f.Append(crash);
        Assert(!Program.AcceptReview(f,ReviewFacts.From(f),result),"manual decision wins");
        h.Apply(crash with {Key="second",Identity=EventIdentity.Create("Application Error",name:"Second.exe")},Now);
        Assert(h.Items.Count==2,"different failing apps stay separate");
        var scm=new Finding{Title="Service failure"};
        scm.Append(new(Signal.Health,Now,"Service failure","Example",Identity:EventIdentity.Create("Service Control Manager","Winmgmt")));
        Assert(ReviewFacts.From(scm).Topic.Contains("WMI"),"known service lookup");
        scm.Component="secret";
        Assert(!AgentReview.Prompt([ReviewFacts.From(scm)]).Contains("secret"),"unknown component redacted");
        var budgetStart=DateTimeOffset.UnixEpoch.AddHours(12);
        var budget=new ReviewBudget(DateTimeOffset.MinValue);
        for(int i=0;i<24;i++)budget=budget.Reserve(budgetStart.AddMinutes(i*5));
        var due=budgetStart.AddMinutes(23*5+30);
        Assert(budget.Next(due.AddTicks(-1))==due && budget.Next(due)<=due,"legacy 24 attempts wait exactly 30 minutes");
        for(int i=0;i<23;i++)budget=budget.Reserve(due.AddMinutes(i*30));
        var failedAttempt=due.AddMinutes(23*30);
        Assert(budget.Next(failedAttempt)<=failedAttempt,"48th attempt allowed");
        budget=budget.Reserve(failedAttempt); // Reserved before review, even if the call fails.
        budget=JsonSerializer.Deserialize<ReviewBudget>(JsonSerializer.Serialize(budget))!;
        var tomorrow=budgetStart.AddDays(1);
        Assert(budget.Next(failedAttempt.AddMinutes(30))==tomorrow && budget.Next(tomorrow.AddTicks(-1))==tomorrow,
            "failed 48th attempt counts across restart");
        Assert(budget.Next(tomorrow)<=tomorrow && budget.Reserve(tomorrow).Recent?.Length==48,
            "only the oldest attempt expires at exactly 24 hours");
        var queue=new EndpointHistory();
        for(int i=0;i<12;i++)queue.Items.Add(new(){Title="Activity",At=Now.AddDays(-2),High=i==11});
        var batch=Program.Candidates(queue,Now);
        Assert(batch.Length==8 && batch[0].Item.High,"older pending items included, priority first");
        foreach(var row in batch)row.Item.LastAttempt=Now;
        Assert(Program.Candidates(queue,Now)[0].Item.LastAttempt==default,"failed reviews do not starve other items");
    }
    static Finding ReportFailure(int minutesAgo,int count=3)
    {
        var at=Now.AddMinutes(-minutesAgo);
        var item=new Finding{Title="Application error 16",At=at,Health=true,Count=count};
        item.Append(new(Signal.Health,at,item.Title,$"Application log · Error · Event 16 · Record {100+minutesAgo}",
            Log:new("Application",100+minutesAgo,16,at),Identity:new EventIdentity("Defender","Status","SecurityCenter"){
                SecurityReport="defender_report_on_failed"
            }));
        if(minutesAgo==80){
            item.LastAttempt=at;
            item.Review="inspect";
            item.Reference="https://learn.microsoft.com/windows/security/";
            item.Reason="Security Center could not publish a Defender status update.";
            item.ReviewVersion=ReviewFacts.From(item).Version();
            item.Warned=true;
        }
        return item;
    }
    static void CheckRecurring()
    {
        var first=ReportFailure(80);
        var newer=ReportFailure(10);
        Assert(Program.Candidates(new(){Items=[ReportFailure(30),newer]},Now).Length==1,"one lookup per repeated status per batch");
        var h=new EndpointHistory{Items=[newer,first]};
        Assert(WindowsIncident.ReuseWarnings(h,Now) && newer.SharedReview && newer.Warning &&
            !Program.TakeWarning(newer) && Program.Candidates(h,Now).Length==0,"repeat avoids duplicate review and alert");
        var restored=JsonSerializer.Deserialize<EndpointHistory>(JsonSerializer.Serialize(h))!;
        Assert(restored.Items[0].SharedReview && restored.Items[0].Warning &&
            WindowsIncident.Group(restored.Items).Length==1,"shared warning survives restart");
        var id=newer.Timeline[0].Identity;
        var repeat=new Observation(Signal.Health,Now,newer.Title,"Event 16","repeat",Log:new("Application",900,16,Now),Identity:id);
        restored.Apply(repeat,Now);
        Assert(restored.Items.Count==2 && restored.Items[0].Count==4 && restored.Items[0].Warning,
            "identical Defender event after restart keeps its review");
        foreach(string boundary in new[]{"decision","status","priority"}){
            var earlier=ReportFailure(8);
            var later=ReportFailure(4);
            if(boundary=="decision")later.Decision="Reviewed";
            if(boundary=="status")later.Timeline[0].SecurityReport="defender_report_off_failed";
            if(boundary=="priority")later.High=true;
            var separated=new EndpointHistory{Items=[later,earlier,first]};
            for(int i=0;i<3;i++)separated.Apply(repeat with {Key="new"+i,Log=new("Application",900+i,16,Now)},Now);
            Assert(separated.Items.Count==4 && earlier.Count==3 && later.Count==3 &&
                separated.Items[0].Pending && separated.Items[0].Count==3,
                "new report within capture window after "+boundary);
            WindowsIncident.ReuseWarnings(separated,Now);
            Assert(separated.Items[0].Pending,"new review required after "+boundary);
        }
        h.Apply(repeat,Now);
        Assert(newer.Count==4 && newer.Warning && newer.LastSeen==Now && !Program.TakeWarning(newer),
            "identical repeat keeps warning and count");
        var group=WindowsIncident.Group(h.Items)[0];
        group.Decide("Reviewed");
        Assert(!first.Open && !newer.Open && WindowsIncident.Group(h.Items).Length==1,"review whole incident");
        var latest=ReportFailure(0);
        h.Items.Insert(0,latest);
        Assert(!WindowsIncident.ReuseWarnings(h,Now) && latest.Pending,"manual decision separates later repeats");
        group.Decide("");
        Assert(first.Warning && newer.Warning && latest.Pending,"undo only selected reports");
        Assert(!WindowsIncident.ReuseWarnings(h,Now.AddDays(1)) && latest.Pending,"no rolling renewal from a copy");
        latest.High=true;
        Assert(!WindowsIncident.ReuseWarnings(h,Now),"do not reuse across severity change");
        latest.High=false;
        latest.Timeline[0].SecurityReport="defender_report_off_failed";
        Assert(!WindowsIncident.ReuseWarnings(h,Now) && latest.Pending,"status transition needs review");
        var pending=ReportFailure(5);
        var facts=ReviewFacts.From(pending);
        var pendingHistory=new EndpointHistory{Items=[pending]};
        pendingHistory.Apply(repeat,Now);
        Assert(pending.Count==4 && Program.AcceptReview(pending,facts,new("inspect","Example","Example")) && pending.Warning,
            "repeat during review does not discard matching assessment");
        var memory=new EndpointHistory();
        foreach(var instance in new[]{"first","second"})
            memory.Apply(new(Signal.Health,Now,"Low virtual memory","Memory",instance,true,
                Identity:new EventIdentity("app","details","provider"){ProcessInstance=instance}),Now);
        Assert(memory.Items.Count==2,"distinct process instances within one capture window");
    }

    static void CheckLocalHealth()
    {
        var f=ReportFailure(80);
        var healthy=new HealthCheck(Now,true,40,Now.AddHours(-1));
        string json=JsonSerializer.Serialize(f),facts=AgentReview.Prompt([ReviewFacts.From(f)]);
        f.Check=healthy;
        Assert(f.Quiet && !f.Warning && !f.Pending && f.Verdict=="inspect" && f.Label=="Protection on",
            "confirm protection without overwriting review");
        Assert(JsonSerializer.Serialize(f)==json && AgentReview.Prompt([ReviewFacts.From(f)])==facts &&
            JsonSerializer.Deserialize<Finding>(json)!.Warning,"health stays local and is checked anew after restart");
        var copy=ReportFailure(30);
        Assert(WindowsIncident.ReuseWarnings(new(){Items=[copy,f]},Now) && copy.Quiet && copy.SharedReview,
            "repeated status inherits health as well as assessment");
        copy.Check=healthy with {At=Now.AddMinutes(-10)};
        copy.LastSeen=Now;
        Assert(copy.Quiet,"identical ON reporting errors after a fresh check stay quiet");
        f.Warned=false;
        Assert(!Program.TakeWarning(f) && !f.Warned,"no toast on verified protection");
        f.Check=healthy with {Protected=false};
        Assert(Program.TakeWarning(f) && !Program.TakeWarning(f),"failed health recheck restores one warning");
        f.Check=healthy with {Protected=null};
        Assert(f.Warning && !f.Quiet,"unknown status cannot quiet a warning");
        f.Check=healthy with {At=Now.AddMinutes(-30)};
        Assert(f.Warning,"stale status cannot quiet a warning");
        f.Check=healthy;
        f.Review="urgent";
        Assert(f.Warning && f.Urgent && Program.TakeWarning(f),"urgent escalation bypasses quieting");
        f.Review="inspect";
        f.High=true;
        f.ReviewVersion=ReviewFacts.From(f).Version();
        Assert(f.Warning,"high priority Defender report");
        f.High=false;
        f.Timeline[0].SecurityReport="defender_report_off_failed";
        f.ReviewVersion=ReviewFacts.From(f).Version();
        Assert(f.Warning,"OFF reporting failures stay visible");
        var memory=new Finding{Title="Low virtual memory",High=true,Health=true,At=Now.AddHours(-3)};
        memory.Append(new(Signal.Health,memory.At,memory.Title,"Memory",Log:new("System",7,2004,memory.At)));
        memory.Check=healthy;
        Assert(memory.Pending && !memory.Quiet,"no local bypass of AI assessment");
        Assert(Program.AcceptReview(memory,ReviewFacts.From(memory),new("inspect","Review","https://learn.microsoft.com/")) &&
            memory.Quiet && !Program.TakeWarning(memory),"only pre-boot memory pressure with headroom is quiet");
        foreach(var sample in new[]{healthy with {Boot=Now.AddDays(-1)},healthy with {CommitPercent=null},
            healthy with {CommitPercent=75},healthy with {At=Now.AddMinutes(1)}}){
            memory.Check=sample;
            Assert(memory.Warning,"same boot, unknown, high commit, or future reading remains actionable");
        }
        memory.Check=healthy;
        memory.LastSeen=Now;
        Assert(memory.Warning,"recurrence after restart stays visible");
    }

    static void CheckReviewContext()
    {
        var item=new Finding{Title="Application error 16",At=Now,Health=true,Count=31};
        item.Append(new(Signal.Health,Now,item.Title,"Event 16",Log:new("Application",42,16,Now)));
        var old=ReviewFacts.From(item);
        Assert(old.Version()==WindowsEvents.Digest("lookup-v1:"+
            """{"Category":"other_system_error","High":false,"Occurrences":31,"Evidence":1,"ProcessConnection":false,"OriginalEvent":true,"Topic":"event ID 16","Signature":"unknown","Location":"unknown"}"""),
            "previous version comparison");
        item.ReviewVersion=old.Version();
        item.Review="insufficient";
        Assert(!item.Pending,"no retry without new facts");
        item.Timeline[0].SecurityReport="secret";
        Assert(ReviewFacts.From(item)==old,"unknown reporting state never transmitted");
        item.Timeline[0].SecurityReport="defender_report_on_failed";
        var facts=ReviewFacts.From(item);
        Assert(item.Pending && facts.Operation=="failed_to_report_ON" && facts.Category=="protection_reporting" &&
            AgentReview.Query(facts).Contains("SecurityCenter event ID 16 Windows Defender"),"retry with provider-specific lookup");
        Assert(!Program.AcceptReview(item,old,new("normal","old","")),"late generic review rejected");
        foreach(string verdict in new[]{"normal","inspect","urgent"}){
            item.Review=verdict;
            Assert(item.Verdict==verdict && !item.Pending,"retain existing sourced decision "+verdict);
        }
        item.Review="insufficient";
        Assert(Program.AcceptReview(item,facts,new("insufficient","Unclear","")) && !item.Pending,"one retry per evidence version");
        var saved=JsonSerializer.Deserialize<Finding>(JsonSerializer.Serialize(item))!;
        Assert(saved.Verdict=="insufficient" && ReviewFacts.From(saved)==facts,"restart retains redacted assessment");
        saved.Timeline[0].SecurityReport="defender_report_off_failed";
        Assert(saved.Pending && ReviewFacts.From(saved).Operation=="failed_to_report_OFF","opposite report invalidates stale result");
        saved.Decision="Expected";
        Assert(!saved.Pending && !saved.Warning,"manual decision respected");
        var tasks=new EndpointHistory();
        var snapshot=new Observation(Signal.Inventory,Now,"Scheduled tasks","Check Task Scheduler.",Entries:new());
        const string xml="<Task><Actions><Exec><Command>secret.exe</Command></Exec></Actions></Task>";
        var a=WindowsSettings.TaskEntry(@"\Microsoft\Windows\private-name",xml);
        var b=WindowsSettings.TaskEntry(@"\private-folder\private-name",xml);
        snapshot.Entries!.Add(a.Id,a.Item);
        tasks.Baselines["Scheduled tasks"]="old";
        Assert(tasks.Apply(snapshot,Now)==null && tasks.Items.Count==0,"migrate from digest without spurious change");
        snapshot.Entries[a.Id]=a.Item with {Digest="updated",ActionDigest="new-action"};
        snapshot.Entries.Add(b.Id,b.Item);
        tasks.Apply(snapshot,Now);
        var finding=tasks.Items[0];
        var change=ReviewFacts.From(finding);
        Assert(change.Changes==new ChangeCounts(1,1,0,1,1,1) && change.Operation=="scheduled_task_inventory_changed" &&
            Dashboard.ActivityTitle(finding).Contains("private-name"),"task classification and local label");
        var prompt=AgentReview.Prompt([change]);
        string json=JsonSerializer.Serialize(tasks);
        Assert(!json.Contains("private") && !json.Contains("secret.exe") && !prompt.Contains("private-name") &&
            !prompt.Contains("secret.exe") && !prompt.Contains(a.Id) && !prompt.Contains("new-action"),"private task data excluded");
        var restored=JsonSerializer.Deserialize<EndpointHistory>(json)!;
        Assert(restored.Apply(snapshot,Now)==null && ReviewFacts.From(restored.Items[0])==change,"task baseline survives restart");
        snapshot.Entries.Remove(a.Id);
        restored.Apply(snapshot,Now);
        Assert(ReviewFacts.From(restored.Items[0]).Changes==new ChangeCounts(1,1,1,1,1,1),"task removal counted");
        var rules=snapshot with {Name="Inbound firewall rules",Entries=new(){["id"]=new("digest","")}};
        tasks.Apply(rules,Now);
        rules.Entries!.Clear();
        tasks.Apply(rules,Now);
        Assert(ReviewFacts.From(tasks.Items[0]) is {Operation:"active_inbound_allow_rules_changed",Changes:{Removed:1,Added:0}},
            "rule removal distinct from addition");
        var service=new Finding{Title="Service configuration changed"};
        service.Append(new(Signal.Change,Now,service.Title,"0 added · 2 modified. private-value"));
        Assert(ReviewFacts.From(service).Changes==new ChangeCounts(0,2,null) &&
            !AgentReview.Prompt([ReviewFacts.From(service)]).Contains("private-value"),"recover old service counts only");
        var opaque=new Finding{Title="Scheduled tasks",At=Now,Review="insufficient"};
        opaque.ReviewVersion=ReviewFacts.From(opaque,enrich:false).Version();
        Assert(opaque.Verdict=="insufficient","old opaque task events do not enter a retry loop");
        Assert(ReviewFacts.From(new(){Title="Windows DNS"}).Topic!=ReviewFacts.From(new(){Title="Windows proxy"}).Topic,
            "separate DNS and proxy topics");
    }
    static void CheckWindows(Storage store)
    {
        var h=new EndpointHistory();
        Guid? Add(Observation observation)=>h.Apply(observation,Now);
        Assert(AppIdentity.Match("ScreenConnect.Client.exe")=="ScreenConnect","portable client");
        Assert(AppIdentity.Match("anydesk-123.exe")=="AnyDesk","custom client");
        Assert(AppIdentity.Match("QuickAssist.exe")=="Quick Assist" && AppIdentity.Match("TeamViewer_Service.exe")=="TeamViewer","products");
        Assert(AppIdentity.Match("backup.exe")==null && AppIdentity.Match("RustDesk.exe")=="RustDesk","ordinary programs");
        Assert(AppIdentity.Location(@"C:\Users\fixture\Downloads\client.exe")=="Downloads","path category");
        Assert(!AppIdentity.Local(@"\\server\binary.exe"),"network file rejected");
        Assert(!AppIdentity.Trusted(Path.GetFullPath(".artifacts/test-store/account")),"unsigned fixture");
        var launch=new Observation(Signal.Launch,Now.AddSeconds(-4),"ScreenConnect","Name only","pid-start");
        Assert(Add(launch)!=null && Add(launch)==null && h.Items.Count==1,"duplicate launch");
        h.Items[0].Decision="Expected";
        Assert(Add(launch with {Kind=Signal.Signature,Detail="Signature checked"})==null && !h.Items[0].Open,"identity never authorizes");
        var link=launch with {Kind=Signal.Outbound,At=Now,Detail="Outbound connection"};
        Assert(Add(link with {Key="reused"})==null && !h.Items[0].High,"PID reuse");
        Assert(Add(link)!=null && h.Items[0].Open && h.Items[0].High,"immediate escalation");
        Assert(Add(link)==null,"duplicate connection");
        Assert(Add(launch with {Key="other"})==null && h.Items.Count==2 && h.Items[0].Open,"per-instance consent with grouping");
        Assert(h.Apply(link with {Key="other",At=Now.AddMinutes(3)},Now.AddMinutes(3))==null && !h.Items[0].High,"expired join");
        var join=new ConnectionJoin(7);
        var fields=WindowsEvents.Fields("<Event><EventData><Data Name='ProcessGuid'>5a8b0415-71cb-4e38-8620-70a15e0ccbfc</Data><Data Name='Initiated'>true</Data><Data Name='ProcessId'>123</Data><Data Name='TerminalSessionId'>7</Data><Data Name='CommandLine'>secret</Data></EventData></Event>");
        Assert(!fields.ContainsKey("CommandLine"),"discard raw arguments");
        Assert(join.Link(3,Now,fields,(_,_,_)=>null)==null,"connection alone");
        Assert(join.Link(1,Now.AddSeconds(-2),fields,(_,_,_)=>"known")?.Key=="known","out of order correlation");
        Assert(new ConnectionJoin(6).Link(1,Now,fields,(_,_,_)=>"foreign")==null,"session isolation");
        var info=new System.Collections.Generic.Dictionary<string,string>{{"LogonType","10"},{"IpAddress","192.0.2.22"}};
        var failure=WindowsEvents.Map("Security",4625,Now,info)!;
        for(int i=0;i<4;i++)Assert(Add(failure)==null,"failed logon threshold");
        Assert(Add(failure)!=null,"failed logon cluster");
        Assert(Add(WindowsEvents.Map("Security",4624,Now,info)!)!=null && h.Items[0].Timeline[0].Text.Contains("repeated"),"remote success escalation");
        info["LogonType"]="3";
        Assert(WindowsEvents.Map("Security",4624,Now,info)==null,"network sign-in excluded");
        Assert(WindowsEvents.Map("Services",7045,Now,info)!=null && WindowsEvents.Map("Services",7036,Now,info)==null,"registration versus start");
        CheckRegistrations();
        Assert(WindowsEvents.Map("Defender",1116,Now,info)!.High,"Defender threat");
        Assert(WindowsEvents.Map("Tasks",106,Now,info)!=null,"task registration");
        info["TargetSid"]="S-1-5-32-544";
        Assert(WindowsEvents.Map("Security",4732,Now,info)!.High,"administrator membership");
        var baseline=new Observation(Signal.Snapshot,Now,"Scheduled tasks","Changed","old");
        Assert(Add(baseline)==null && Add(baseline)==null && Add(baseline with {Key="new"})!=null,"task reconciliation");
        var inventory=new Observation(Signal.Inventory,Now,"Services","Check Services",Entries:new());
        Assert(Add(inventory)==null,"initial baseline");
        inventory.Entries!.Add("digest",new("image","Private fixture name"));
        Assert(Add(inventory)!=null && h.Items[0].LocalNames[0]=="Private fixture name","new service");
        Assert(Add(inventory)==null,"service unchanged");
        inventory.Entries["digest"]=new("update","Private fixture name");
        Assert(Add(inventory)!=null && h.Items[0].Title.Contains("changed"),"service update");
        var startup=inventory with {Name="Startup apps",Entries=new()};
        Add(startup);
        startup.Entries!.Add("token",new("value","Private fixture name"));
        Assert(Add(startup)!=null && h.Items[0].Title=="New startup application","startup app");
        var fault=WindowsEvents.Health("System","disk",7,2,1,Now);
        Assert(Add(fault)!=null && h.Items[0].Health && h.Items[0].High,"storage event");
        Assert(Add(fault)==null && h.Items[0].Count==1,"replayed log record");
        for(int i=2;i<=4;i++){
            var crash=WindowsEvents.Health("Application","Application Error",1000,2,i,Now);
            Assert(Add(crash).HasValue==(i==4),"repeated failures");
        }
        Assert(h.Items[0].Count==3 && h.Items[0].Open,"grouped health events");
        Assert(WindowsEvents.Health("System","Microsoft-Windows-Kernel-Power",41,1,88,Now).High,"unexpected shutdown");
        Assert(WindowsEvents.Health("System","Ntfs",55,2,89,Now).High,"file system damage");
        Assert(WindowsEvents.Health("System","Microsoft-Windows-WHEA-Logger",18,2,90,Now).High,"hardware error");
        Assert(WindowsEvents.Health("System","Service Control Manager",7031,2,91,Now).Name=="Service failure","service crash");
        Assert(WindowsEvents.Health("System","Microsoft-Windows-WindowsUpdateClient",20,2,92,Now).Name=="Windows update failure","update failure");
        Assert(Add(new(Signal.Coverage,Now,"Security","Unavailable"))==null && h.Coverage["Security"].Text=="Unavailable","denied access");
        Assert(Add(new(Signal.Gap,Now,"Monitoring resumed","Check coverage."))==null,"sleep gap");
        var bounded=new EndpointHistory();
        for(int i=0;i<270;i++)bounded.Apply(new(Signal.Launch,Now,"TeamViewer","Example",i.ToString()),Now);
        Assert(bounded.Items.Count==250 && bounded.ExpiredEarly==20,"bounded summaries");
        Assert(!JsonSerializer.Serialize(h).Contains("Private fixture") && !JsonSerializer.Serialize(h).Contains("192.0.2.22"),"summary redaction");
        store.Write("windows-events",h);
        var restored=store.Read<EndpointHistory>("windows-events")!;
        Assert(restored.Apply(fault,Now)==null && restored.Items.Count==h.Items.Count,"restart replay");
        Assert(restored.Apply(startup,Now)==null,"inventory survives restart");
        restored.ResetSources();
        Assert(restored.LiveInventory.Count==0,"discard live inventory on stop");
        Assert(restored.Prune(Now.AddDays(8)) && restored.Items.Count==0,"expiry");
        store.ClearWindows();
        Assert(store.Read<EndpointHistory>("windows-events")==null && store.Read<Settings>("account")!=null,"independent deletion");
    }

    static void CheckRegistrations()
    {
        const string path=@"C:\Program Files\Private\agent.exe";
        var fields=WindowsEvents.Fields($"<Event><EventData><Data Name='ImagePath'>&quot;{path}&quot; --token secret</Data>"+
            "<Data Name='ServiceName'>Private Agent</Data></EventData></Event>");
        var change=WindowsEvents.Map("Services",7045,Now,fields)! with {Log=new("System",42,7045,Now)};
        var service=change.Services![0];
        Assert(service.Name=="Private Agent" && service.Executable==path,"service 7045 fields and quoted executable");
        Assert(ServiceRegistration.Parse("test",path+" -k secret").Executable==path,"unquoted path with spaces");
        Assert(ServiceRegistration.Parse("test",@"%SystemRoot%\System32\svchost.exe -k netsvcs").Executable==
            @"%SystemRoot%\System32\svchost.exe","preserve environment reference");
        Assert(ServiceRegistration.Parse("test",@"\SystemRoot\System32\drivers\example.SYS").Executable.EndsWith(".SYS"),"driver registration");
        Assert(ServiceRegistration.Parse("test","\"bad --secret").Executable=="Unavailable" &&
            ServiceRegistration.Parse("","").Name=="Unavailable","missing or malformed registration");
        Assert(!ServiceRegistration.Parse("test\n\u202e","host --key secret.exe").Description.Contains("secret") &&
            !ServiceRegistration.Parse("test\n\u202e","").Name.Contains('\n'),"unsafe service display");
        var h=new EndpointHistory();
        var inventory=new Observation(Signal.Inventory,Now,"Services","Check Services",Entries:new());
        h.Apply(inventory,Now);
        h.Apply(change,Now);
        inventory.Entries!.Add("first",new("first-digest","Private Agent",Service:service));
        inventory.Entries.Add("second",new("second-digest","Second",Service:ServiceRegistration.Parse("Second","second.exe /run")));
        h.Apply(inventory,Now);
        var item=h.Items[0];
        Assert(h.Items.Count==1 && item.Timeline[0].Services[0]==service && item.Timeline[1].Services[1].Executable=="second.exe",
            "grouped event and registry services retain paired names and paths");
        Assert(Dashboard.ActivityTitle(item)=="New service · Private Agent" && service.HasDetails,"service name in activity list");
        var json=JsonSerializer.Serialize(h);
        var review=JsonSerializer.Serialize(ReviewFacts.From(item));
        h.Apply(change with {Services=[ServiceRegistration.Parse("Unrelated","other.exe")]},Now);
        Assert(h.Items.Count==2 && Dashboard.ActivityTitle(h.Items[0]).Contains("Unrelated"),"separate service event gets its own review");
        Assert(!json.Contains("Private") && !json.Contains("secret") && !json.Contains(".exe") && !review.Contains("Private") &&
            !review.Contains(".exe") && review.Contains("service_registration"),"service history and review redaction");
        var restored=JsonSerializer.Deserialize<EndpointHistory>(json)!;
        inventory.Entries["second"]=new("new-digest","Second",Service:ServiceRegistration.Parse("Second","changed.exe"));
        var original=restored.Items[0];
        restored.Apply(inventory,Now);
        Assert(original.Timeline[1].Services.Length==1 && original.Timeline[1].Services[0]==service,"restore only matching registry images");
        restored.ResetSources();
        Assert(original.Timeline[1].Services.Length==0,"clear restored details on stop");
    }
}
