using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;

namespace Perimeter;

sealed partial class Program
{
    readonly DispatcherTimer localTimer=new(){Interval=TimeSpan.FromMilliseconds(400)};
    EndpointHistory local=new();
    EndpointHistory? sampleLocal;
    WindowsSensor? sensor;
    readonly ProcessStartOptIn liveStarts=new(Environment.GetCommandLineArgs());
    MonitoringOptions options=new();
    DateTimeOffset previousTick,nextRefresh,nextSave;
    int lastLost,toastPage=1;
    Guid? toastId;
    string? localError;
    bool unreadable;
    bool resumed;
    DateTimeOffset verifyUntil,nextVerification;

    // Short, explicitly requested startup check. No finding text, paths or log records.
    void VerifyStartup(DateTimeOffset now)
    {
        if(now>=verifyUntil || now<nextVerification)return;
        nextVerification=now.AddSeconds(10);
        var review=local.Coverage.GetValueOrDefault("Codex review")?.Text;
        string state=review switch {
            null => "off",
            string s when s.StartsWith("Unavailable") => "failed",
            string s when s.Contains(" reviewed") => "complete",
            string s when s.StartsWith("Next eligible") => "cooldown",
            string s when s.StartsWith("Reviewing") => "in-progress",
            _ => "waiting"
        };
        var incidents=WindowsIncident.Group(local.Items).Select(i=>i.Latest).ToArray();
        var status=new {
            At=now,Pid=Environment.ProcessId,Monitoring=sensor!=null,Muted=muted.Checked,
            Paired=config!=null,Agent=options.ReviewEnabled,options.Extended,options.Patches,StorageOK=localError==null,
            local.LastCheck,local.Dropped,Feeds=local.Coverage.Count,LaunchSource=sensor?.LaunchSource,
            Gaps=local.Coverage.Where(x=>x.Value.Text.StartsWith("Unavailable") ||
                x.Value.Text.StartsWith("Incomplete") || x.Value.Text.StartsWith("Worker stopped"))
                .Select(x=>x.Key).ToArray(),
            Open=incidents.Count(x=>x.Warning),High=incidents.Count(x=>x.Urgent),Pending=incidents.Count(x=>x.Pending),
            ServiceRecordsWithDetails=local.Items.SelectMany(x=>x.Timeline).Count(e=>
                e.Log is {Channel:"System",Number:7045} && e.Services.Any(s=>s.HasDetails)),
            Reviewed=local.Items.Count(x=>x.Verdict!=null),Review=state
        };
        try {store.Write("startup-check",status);}
        catch(Exception e) when(StorageError(e)){verifyUntil=default;}
    }

    void BindLocal()
    {
        window.ToggleMonitor=()=>{
            if(!options.Enabled && MessageBox.Show(window,
                "Check this Windows session for remote tools, services, startup entries and setting changes? Perimeter also reads local system health and protection logs. Redacted history stays encrypted on this PC for up to seven days. Monitoring stops when you exit.",
                "Enable local monitoring",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            ChangeOptions(options with {Enabled=!options.Enabled});
        };
        window.ToggleExtended=()=>ChangeOptions(options with {Extended=!options.Extended});
        BindValidation();
        window.ToggleRouter=()=>{
            ChangeOptions(options with {RouterPaused=!options.RouterPaused});
            if(!options.RouterPaused)_=Poll();
        };
        window.Decision=(group,state)=>{
            var history=sampleLocal??local;
            if(!group.Members.All(history.Items.Contains))return;
            group.Decide(state);
            if(sampleLocal==null)SaveLocal();
            Render();
        };
        window.ClearLocal=()=>{
            if(MessageBox.Show(window,"Delete Windows history and comparison baselines? Current settings become the starting inventory. Recent system errors may be read again. Router history is unchanged.",
                "Clear local data",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            try {
                store.ClearWindows();
                local=new();
                unreadable=false;
                localError=null;
                RestartSensor();
            }catch(Exception e) when(StorageError(e)){localError="Could not clear Windows history.";}
            Render();
        };
        localTimer.Tick+=(_,_)=>Drain();
    }

    void StartLocal()
    {
        try {
            options=store.Read<MonitoringOptions>("monitoring")??new();
            local=store.Read<EndpointHistory>("windows-events")??new();
            if(local.Prune(DateTimeOffset.UtcNow))SaveLocal();
        } catch(Exception e) when(StorageError(e)){
            options=new();
            unreadable=true;
            localError="Local data unavailable. Clear Windows history to start over.";
        }
        RestartSensor();
        localTimer.Start();
    }
    void ChangeOptions(MonitoringOptions next)
    {
        bool restart=options.Enabled!=next.Enabled || options.Extended!=next.Extended;
        try{
            store.Write("monitoring",next);
            options=next;
            if(restart)RestartSensor();
        }catch(Exception e) when(StorageError(e)){
            if(!next.Enabled && options.Enabled){
                options=options with {Enabled=false};
                RestartSensor();
            }
            localError="Could not save monitoring preferences. Check settings again after restart.";
        }
        Render();
    }
    void RestartSensor()
    {
        sensor?.Dispose();
        sensor=null;
        lastLost=0;
        local.ResetSources();
        ResetValidation();
        previousTick=DateTimeOffset.UtcNow;
        if(options.Enabled && !unreadable){
            if(local.LastSummary==default)local.LastSummary=previousTick;
            if(local.LastCheck!=default && previousTick-local.LastCheck>TimeSpan.FromMinutes(1))
            {
                resumed=true;
                local.Apply(new(Signal.Gap,previousTick,"Monitoring resumed","Windows was not continuously monitored since the previous snapshot."),previousTick);
            }
            sensor=new(options.Extended,liveStarts.Take());
            RestoreEventDetails(sensor);
        }
    }
    void RestoreEventDetails(WindowsSensor owner)
    {
        var entries=local.Items.SelectMany(x=>x.Timeline)
            .Where(e=>e.Log!=null).ToArray();
        if(entries.Length==0)return;
        _=Task.Run(async ()=>{
            foreach(var entry in entries){
                if(owner.Stopped)return;
                var identity=entry.Log!.ReadIdentity();
                var service=entry.Log.ReadService();
                if(service==null && identity==null)continue;
                await app.Dispatcher.InvokeAsync(()=>{
                    if(sensor!=owner)return;
                    entry.Identity=identity;
                    if(identity?.SecurityReport is string report)entry.SecurityReport=report;
                    if(service!=null)entry.Services=[service];
                });
            }
        });
    }
    void SaveLocal()
    {
        if(unreadable)return;
        try{store.Write("windows-events",local);}
        catch(Exception e) when(StorageError(e)){localError="Could not save Windows history. Current events are in memory only.";}
    }
    void StopLocal()
    {
        validation.Cancel();
        localTimer.Stop();
        sensor?.Dispose();
        if(options.Enabled)SaveLocal();
    }
    void Drain()
    {
        var now=DateTimeOffset.UtcNow;
        bool dirty=false;
        if(sensor!=null){
            ScheduleValidation(now);
            if(now-previousTick>TimeSpan.FromSeconds(45)){
                resumed=true;
                local.Apply(new(Signal.Gap,now,"Monitoring resumed","Windows monitoring paused or was delayed. Check coverage for missed activity."),now);
                dirty=true;
            }
            previousTick=now;
            int lost=sensor.Lost;
            if(lost>lastLost){
                local.Dropped+=lost-lastLost;
                lastLost=lost;
                local.Apply(new(Signal.Gap,now,"Coverage incomplete","The event queue or log read limit was reached."),now);
                dirty=true;
            }
            for(int i=0;i<256 && sensor.Reader.TryRead(out var observation);i++){
                int count=local.Items.Count;
                var id=local.Apply(observation,now);
                dirty|=id!=null || count!=local.Items.Count || observation.Kind is Signal.Signature or Signal.Outbound or Signal.Health or Signal.Change;
            }
            if(resumed && local.Coverage.TryGetValue("Application health",out var health) && now-health.At<TimeSpan.FromSeconds(5)){
                Toast(new("Perimeter · Monitoring resumed","Review the report for gaps and recent activity.",false),2);
                resumed=false;
            } else if(now-local.LastSummary>=TimeSpan.FromDays(1)){
                local.LastSummary=now;
                Toast(new("Perimeter · Daily report","Your local summary is ready.",false),2);
                dirty=true;
            }
        }
        if(now>=nextSave || dirty){
            bool pruned=local.Prune(now);
            if(sensor!=null && options.ReviewEnabled)dirty|=WindowsIncident.ReuseWarnings(local,now);
            if(sensor!=null || pruned)SaveLocal();
            dirty|=pruned;
            nextSave=now.AddMinutes(1);
        }
        if(dirty || (sensor!=null && now>=nextRefresh)){
            nextRefresh=now.AddSeconds(10);
            Render();
        }
        VerifyStartup(now);
    }
}
