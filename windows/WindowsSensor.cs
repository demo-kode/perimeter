using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace Perimeter;

// One reader serializes process and event-log correlation. Slow providers cannot
// block router polling, disk persistence or toast delivery on the WPF dispatcher.
sealed class WindowsSensor : IDisposable
{
    readonly CancellationTokenSource stop=new();
    readonly Channel<Observation> inbox=Channel.CreateBounded<Observation>(512);
    readonly Channel<(int Pid,string Name,DateTimeOffset At)> starts=Channel.CreateBounded<(int,string,DateTimeOffset)>(256);
    readonly Dictionary<int,(long Start,string? Family)> seen=new();
    readonly Dictionary<string,long> cursors=new();
    readonly Dictionary<string,DateTimeOffset> lastRead=new();
    readonly Dictionary<string,DateTimeOffset> retry=new();
    readonly int session;
    readonly bool extended;
    readonly ConnectionJoin links;
    readonly DateTimeOffset enrolled=DateTimeOffset.UtcNow;
    int lost;
    volatile string? liveSource;
    public string LaunchSource => liveSource ?? "Snapshots";
    public int Lost=>Volatile.Read(ref lost);
    public ChannelReader<Observation> Reader=>inbox.Reader;

    public WindowsSensor(bool extra, bool tryService)
    {
        extended=extra;
        using var self=Process.GetCurrentProcess();
        session=self.SessionId;
        links=new(session);
        _=Task.Run(Run);
        if(tryService) _=Task.Run(WatchStarts);
        else Status("Process starts","Snapshots only · brief apps may be missed");
    }

    WindowsSensor()
    {
        links=new(-1);
    }

    // A one-shot diagnostic for read access. No process inspection, Security
    // log, names, network activity, background worker or saved preferences.
    internal static int CheckHealth()
    {
        using var probe=new WindowsSensor();
        var history=new EndpointHistory();
        var now=DateTimeOffset.UtcNow;
        probe.ReadLogs(now);
        WindowsSettings.Read(probe.Emit);
        while(probe.Reader.TryRead(out var row))history.Apply(row,DateTimeOffset.UtcNow);
        Directory.CreateDirectory(".artifacts");
        var lines=history.Coverage.Select(x=>x.Key+" · "+x.Value.Text)
            .Concat(history.Items.Where(x=>x.Health).GroupBy(x=>x.Title)
                .Select(x=>x.Key+" · "+x.Sum(i=>i.Count)+" records"))
            .Append("Dropped items or truncated batches · "+probe.Lost);
        File.WriteAllLines(".artifacts/health-check.txt",lines);
        return history.Coverage.Any(x=>x.Key.EndsWith("health") && x.Value.Text.StartsWith("Unavailable"))?1:0;
    }
    public bool Stopped=>stop.IsCancellationRequested;
    public void Dispose()=>stop.Cancel();
    void Emit(Observation o)
    {
        if(!stop.IsCancellationRequested && !inbox.Writer.TryWrite(o))Interlocked.Increment(ref lost);
    }
    void Status(string name,string detail)=>Emit(new(Signal.Coverage,DateTimeOffset.UtcNow,name,detail));
    void QueueStart(int pid,string name)
    {
        if(!starts.Writer.TryWrite((pid,name,DateTimeOffset.UtcNow)))Interlocked.Increment(ref lost);
    }
    void Connected(string source)
    {
        liveSource=source;
        Status("Process starts",source+" · listening");
    }
    async Task WatchStarts()
    {
        // Each connection creates a system WMI subscription. Never reconnect
        // in a loop or open a second subscription directly from the tray.
        try {
            await ProcessStartClient.ReceiveAsync(()=>Connected("Windows service"),QueueStart,stop.Token);
        } catch(Exception) { /* Snapshots continue if the verified stream fails. */ }
        finally {
            liveSource=null;
            if(!stop.IsCancellationRequested)Status("Process starts","Unavailable · using snapshots");
        }
    }
    async Task Run()
    {
        DateTimeOffset scan=default,logs=default,settings=default,inventory=default;
        try {
            while(!stop.IsCancellationRequested){
                var now=DateTimeOffset.UtcNow;
                for(int n=0;n<128 && starts.Reader.TryRead(out var entry);n++){
                    string? family=AppIdentity.Match(entry.Name);
                    if(Identify(entry.Pid,null,null)==null && family!=null)
                        Emit(new(Signal.Launch,entry.At,family,"Possible short-lived app · name only. Identity unavailable.",Guid.NewGuid().ToString(),
                            Identity:EventIdentity.Create(null,name:entry.Name,pid:entry.Pid)));
                }
                if(now>=scan || (liveSource==null && scan>now.AddSeconds(2))){
                    Snapshot();
                    scan=now.AddSeconds(liveSource!=null?10:2);
                }
                if(now>=logs){
                    ReadLogs(now);
                    logs=now.AddSeconds(2);
                }
                if(now>=settings){
                    WindowsSettings.Read(Emit);
                    settings=now.AddSeconds(30);
                }
                if(extended && now>=inventory){
                    WindowsSettings.Extended(Emit);
                    inventory=now.AddMinutes(5);
                }
                await Task.Delay(250,stop.Token);
            }
        } catch(OperationCanceledException) when(stop.IsCancellationRequested) { }
        catch(Exception){Status("Windows monitor","Worker stopped · restart monitoring");}
    }
    void Snapshot()
    {
        int skipped=0;
        var alive=new HashSet<int>();
        try {
            foreach(var p in Process.GetProcesses()){
                using(p){
                    if(stop.IsCancellationRequested)continue;
                    try {
                        if(p.SessionId!=session)continue;
                        alive.Add(p.Id);
                        Inspect(p,null,null);
                    }catch(Exception){skipped++;}
                }
            }
            foreach(int id in seen.Keys.Except(alive).ToArray())seen.Remove(id);
            Status("Running apps",(liveSource!=null?"Launch events + snapshots":"Snapshots only · brief apps may be missed")+
                (skipped==0?"":$" · {skipped} unreadable"));
        } catch(Exception){Status("Running apps","Unavailable");}
    }
    string? Identify(int pid,DateTimeOffset? stamp,string? hint)
    {
        try {using var p=Process.GetProcessById(pid);return p.SessionId==session ? Inspect(p,stamp,hint) : null;}
        catch(Exception){return null;}
    }
    string? Inspect(Process p,DateTimeOffset? sysmon,string? hint)
    {
        var started=new DateTimeOffset(p.StartTime).ToUniversalTime();
        if(sysmon!=null && (sysmon.Value-started).Duration()>TimeSpan.FromSeconds(1))return null;
        string key=p.Id+"-"+started.UtcTicks;
        if(seen.TryGetValue(p.Id,out var known) && known.Start==started.UtcTicks && (known.Family!=null || hint==null))
            return known.Family==null?null:key;
        string processName=p.ProcessName;
        string? name=AppIdentity.Match(processName);
        string? file=null,metadata=null;
        try {
            string? path=p.MainModule?.FileName;
            if(path!=null && AppIdentity.Local(path)){
                file=path;
                metadata=AppIdentity.Metadata(path);
            }
        }catch(Exception) when(name!=null || hint!=null){ }
        string? product=metadata??hint??name;
        seen[p.Id]=(started.UtcTicks,product);
        if(product==null)return null;
        var now=DateTimeOffset.UtcNow;
        string kind=started<enrolled ? "Already running" : "Launch observed";
        string evidence=metadata!=null?"product metadata match":hint!=null?"Sysmon product match":"possible name match only";
        var identity=EventIdentity.Create(null,name:processName,image:file,pid:p.Id);
        Emit(new(Signal.Launch,now,product,$"{kind} · {AppIdentity.Location(file)} · {evidence}.",key,
            Raw:$"Observed PID {p.Id}\nStart UTC {started:O}\nImage {file??"unavailable"}",Identity:identity));
        if(file!=null){
            bool trusted=false;
            try {trusted=AppIdentity.Trusted(file);}catch(Exception){ }
            Emit(new(Signal.Signature,DateTimeOffset.UtcNow,"",trusted?
                "Windows trusted the file signature offline. This does not establish consent.":
                "File signature could not be verified offline.",key,Identity:identity));
        }
        return key;
    }
    void ReadLogs(DateTimeOffset now)
    {
        const string errors="Level=1 or Level=2";
        Read("System health","System",errors+" or (Level=3 and (EventID=51 or EventID=153 or EventID=157 or EventID=17 or EventID=19 or (EventID=2004 and Provider[@Name='Microsoft-Windows-Resource-Exhaustion-Detector'])))",true,now);
        Read("Application health","Application",errors,true,now);
        foreach(var feed in WindowsEvents.Feeds){
            if(!extended && feed.Name is "Sysmon" or "Security")continue;
            Read(feed.Name=="Services"?"Service log":feed.Name,feed.Channel,"EventID="+feed.Ids,false,now);
        }
    }
    void Read(string name,string channel,string condition,bool health,DateTimeOffset now)
    {
        if(stop.IsCancellationRequested || retry.GetValueOrDefault(name)>now)return;
        try {
            bool first=!cursors.TryGetValue(name,out var cursor);
            var since=lastRead.GetValueOrDefault(name,health?now.AddDays(-1):enrolled);
            long window=Math.Clamp((long)(now-since).TotalMilliseconds+5000,5000,86400000);
            if(window==86400000 && !first)Interlocked.Increment(ref lost);
            string filter=first?"":$" and EventRecordID > {cursor}";
            var query=new EventLogQuery(channel,PathType.LogName,$"*[System[({condition}) and TimeCreated[timediff(@SystemTime) <= {window}]{filter}]]"){ReverseDirection=true};
            using var reader=new EventLogReader(query);
            var batch=new List<EventRecord>();
            long latest=cursor;
            try {
                while(!stop.IsCancellationRequested && reader.ReadEvent() is EventRecord record){
                    if(batch.Count==128){record.Dispose();Interlocked.Increment(ref lost);break;}
                    batch.Add(record);
                }
                batch.Reverse();
                foreach(var row in batch){
                    if(row.RecordId is not long id || row.TimeCreated is not DateTime created)continue;
                    latest=Math.Max(latest,id);
                    var at=new DateTimeOffset(created).ToUniversalTime();
                    if(!health && at<enrolled)continue;
                    var source=new LogPointer(channel,id,row.Id,at);
                    if(health){
                        string provider=row.ProviderName??"";
                        var observation=WindowsEvents.Health(channel,provider,row.Id,row.Level??2,id,at);
                        EventIdentity? identity=null;
                        if((channel=="Application" && provider=="SecurityCenter" && row.Id==16) ||
                            row.Id is 1000 or 1002 or 1026 or 2004 or 7000 or 7001 or 7009 or 7011 or 7023 or 7024 or 7031 or 7034 or 7045){
                            try {identity=WindowsEvents.Identity(row.ToXml());}
                            catch(EventLogException){ /* Keep the health observation even without XML. */ }
                        }
                        Emit(observation with {Log=source,Identity=identity??EventIdentity.Create(provider)});
                        continue;
                    }
                    if(name=="Service log" && row.ProviderName!="Service Control Manager")continue;
                    var xml=row.ToXml();
                    var data=WindowsEvents.Fields(xml);
                    var mapped=name=="Sysmon"?links.Link(row.Id,at,data,(pid,time,family)=>Identify(pid,time,family)):
                        WindowsEvents.Map(name=="Service log"?"Services":name,row.Id,at,data);
                    if(mapped!=null)Emit(mapped with {Log=source,Identity=WindowsEvents.Identity(xml)});
                }
            } finally {foreach(var r in batch)r.Dispose();}
            cursors[name]=latest;
            lastRead[name]=now;
            Status(name,health?"Reading errors and critical events":"Readable · depends on audit settings");
        } catch(Exception){
            Status(name,"Unavailable · check permissions or provider");
            retry[name]=now.AddMinutes(1);
        }
    }
}
