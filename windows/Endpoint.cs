using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace Perimeter;

// Keep local service details out of the journal. Rehydrate from the exact
// event record or a matching registration fingerprint when still available.
enum Signal { Launch, Signature, Outbound, Failure, SignIn, Change, Snapshot, Coverage, Gap, Health, Inventory, Patch }
record Observation(Signal Kind, DateTimeOffset At, string Name, string Detail, string Key="", bool High=false,
    Dictionary<string,InventoryItem>? Entries=null,LogPointer? Log=null,string? Raw=null,ServiceRegistration[]? Services=null,
    [property:JsonIgnore] EventIdentity? Identity=null,ChangeCounts? Changes=null);
record InventoryItem(string Digest,string Label,string? Raw=null,ServiceRegistration? Service=null,string? TaskClass=null,
    string? ActionDigest=null);
record ChangeCounts(int Added,int Modified,int? Removed,int WindowsTaskFolder=0,int OtherTaskFolder=0,int? EditedTaskActions=null);
record Evidence(DateTimeOffset At,string Text,LogPointer? Log=null)
{
    [JsonIgnore] public ServiceRegistration[] Services { get; set; }=[];
    [JsonIgnore] public EventIdentity? Identity { get; set; }
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] public ChangeCounts? Changes { get; init; }
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] public string? SecurityReport { get; set; }
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] public string[]? ServiceKeys { get; init; }
}
sealed class Finding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = "";
    public DateTimeOffset At { get; set; }
    public bool High { get; set; }
    public bool Remote { get; set; }
    public bool Information { get; set; }
    public bool Health { get; set; }
    public int Count { get; set; }=1;
    [JsonIgnore] public List<string> LocalNames { get; }=[];
    [JsonIgnore] public List<string> RawDetails { get; }=[];
    public string? Review { get; set; }
    public string? ReviewVersion { get; set; }
    public DateTimeOffset LastAttempt { get; set; }
    public string? Reference { get; set; }
    public string? Reason { get; set; }
    public bool Warned { get; set; }
    public bool WarnedUrgent { get; set; }
    public bool SharedReview { get; set; }
    [JsonIgnore] public HealthCheck? Check { get; set; }
    public Guid? DecisionBatch { get; set; }
    public DateTimeOffset? LastSeen { get; set; }
    public string? Component { get; set; }
    public string? PatchKey { get; set; }
    public bool Closed { get; set; }
    public void Append(Observation o)
    {
        Check=null;
        Review=ReviewVersion=Reference=Reason=null;
        SharedReview=false;
        if(o.At>At && (LastSeen==null || o.At>LastSeen))LastSeen=o.At;
        if(Component==null){
            string? subject=o.Services?.FirstOrDefault()?.Name??o.Identity?.Summary.Split(" · ")[0];
            if(subject?.StartsWith("Service ",StringComparison.Ordinal)==true)subject=subject[8..];
            var component=EventIdentity.PublicComponent(subject);
            if(component.Length>0)Component=component;
        }
        if(Timeline.Count<8)Timeline.Add(new(o.At,o.Detail,o.Log){
            Identity=o.Identity,SecurityReport=o.Identity?.SecurityReport,Changes=o.Changes,
            Services=o.Services??[],
            ServiceKeys=o.Log==null ? o.Services?.Select(s=>s.Fingerprint).ToArray() : null
        });
        if(o.Raw!=null && RawDetails.Count<8)RawDetails.Add(o.Raw[..Math.Min(4096,o.Raw.Length)]);
    }
    public string Decision { get; set; } = "";
    public List<Evidence> Timeline { get; set; } = [];
    [JsonIgnore] public bool Open => !Closed && !Information && Decision.Length==0;
    [JsonIgnore] public string? DefenderReport {
        get {
            if(!Health || Title!="Application error 16")return null;
            var entry=Timeline.FirstOrDefault();
            if(entry?.Log is not {Channel:"Application",Number:16})return null;
            return entry.SecurityReport switch {
                "defender_report_on_failed"=>"ON",
                "defender_report_off_failed"=>"OFF",
                _=>null
            };
        }
    }
    [JsonIgnore] public string? Verdict {
        get {
            if(Review is not ("normal" or "insufficient" or "inspect" or "urgent"))return null;
            if(ReviewVersion==ReviewFacts.From(this).Version())return Review;
            // Keep previous decisions on unchanged evidence. Only inconclusive
            // results get another attempt when new diagnostic facts are available.
            return Review!="insufficient" && ReviewVersion==ReviewFacts.From(this,enrich:false).Version()?Review:null;
        }
    }
    [JsonIgnore] public bool Pending => Open && Verdict==null;
    [JsonIgnore] public bool Quiet => Open && Check?.Recovered(this,DateTimeOffset.UtcNow)==true && Verdict=="inspect";
    [JsonIgnore] public bool Warning => Open && (Verdict is "inspect" or "urgent") && !Quiet;
    [JsonIgnore] public bool Urgent => Open && Verdict=="urgent";
    [JsonIgnore] public string Label => Closed?"No longer matched":Decision.Length>0 ? Decision : Information ? "Information" :
        Quiet ? (DefenderReport!=null?"Protection on":"Past memory pressure") :
        Verdict switch { "normal"=>"Likely normal", "insufficient"=>"Inconclusive", "inspect"=>"Warning",
            "urgent"=>"High priority", _=>"Pending AI review" };
    [JsonIgnore] public string Advice => DefenderReport!=null ?
        "Open Windows Security → Virus & threat protection and check the active antivirus provider and protection status. The failed status report alone cannot tell you whether protection is on." :
        Title=="Scheduled tasks" ? "Check Task Scheduler for the changed tasks. Compare their actions, triggers and publishers with software you installed or updated." :
        Title=="Inbound firewall rules" ? "Check the affected inbound rules in Windows Defender Firewall with Advanced Security. Verify the app and network profiles before allowing access." :
        Title=="Low virtual memory" ?
        "Check Commit size in Task Manager → Details. Compare the event time and PID before attributing the growth. A shared host may run several services." : PatchKey!=null ?
        "Review this Microsoft security update in Windows Update. The match is based on the indicated build and KB. Check again after installing and restarting." : Health ?
        "Match the time and event ID in Event Viewer. Check Reliability Monitor for a pattern. Back up important files before investigating storage or hardware errors." : Remote ?
        "If you didn’t request support, end the call, disconnect this PC and call someone you trust." :
        Title.Contains("sign-in") ? "Review Remote Desktop access and successful sign-ins in Windows. Check with the owner before changing settings." :
        Title.Contains("Defender") ? "Check Windows Security and your antivirus provider for current protection and recommended actions." :
        Information ? "Check monitoring coverage. Changes while unavailable may have gone unseen." :
        "Check this change in Windows settings with the device owner. Updates and planned maintenance can cause legitimate changes.";
}

sealed class EndpointHistory
{
    public List<Finding> Items { get; set; } = [];
    public Dictionary<string,string> Baselines { get; set; } = [];
    public Dictionary<string,Dictionary<string,string>> Inventory { get; set; } = [];
    public Dictionary<string,string> TaskActions { get; set; } = [];
    public List<string> Seen { get; set; }=[];
    public List<long> Minutes { get; set; } = [];
    public int Dropped { get; set; }
    public DateTimeOffset LastSummary { get; set; }
    public DateTimeOffset LastCheck { get; set; }
    public DateTimeOffset PatchChecked { get; set; }
    public string PatchStatus { get; set; }="";
    public int ExpiredEarly { get; set; }
    [JsonIgnore] public Dictionary<string,Evidence> Coverage { get; } = new();
    [JsonIgnore] public Dictionary<string,string[]> LiveInventory { get; } = new();
    readonly Dictionary<string,Finding> launches = new();
    readonly Dictionary<string,Queue<DateTimeOffset>> failures = new();
    readonly Dictionary<string,DateTimeOffset> notified = new();
    public bool Prune(DateTimeOffset now)
    {
        int previous=Items.Count;
        Items.RemoveAll(x=>x.At<now.AddDays(-7));
        if(Items.Count>250) {
            ExpiredEarly+=Items.Count-250;
            Items.RemoveRange(250,Items.Count-250);
        }
        foreach(var id in launches.Where(x=>!Items.Contains(x.Value)).Select(x=>x.Key).ToArray()) launches.Remove(id);
        Minutes.RemoveAll(m=>m<now.AddDays(-1).ToUnixTimeSeconds()/60);
        return previous!=Items.Count;
    }
    bool servicesRestored;
    public void ResetSources()
    {
        servicesRestored=false;
        Coverage.Clear();
        LiveInventory.Clear();
        foreach(var item in Items){
            item.LocalNames.Clear();
            item.RawDetails.Clear();
            foreach(var entry in item.Timeline){entry.Services=[];entry.Identity=null;}
        }
        launches.Clear();
        failures.Clear();
        notified.Clear();
    }
    public Guid? Apply(Observation o,DateTimeOffset now)
    {
        if(o.At<now.AddDays(-7) || o.At>now.AddMinutes(1))return null;
        if(o.Kind==Signal.Inventory && o.Entries!=null){
            bool tasks=o.Name=="Scheduled tasks",rules=o.Name=="Inbound firewall rules";
            if(!tasks && !rules)
                LiveInventory[o.Name]=o.Entries.Values.Select(x=>x.Label).Order(StringComparer.OrdinalIgnoreCase).ToArray();
            if(o.Name=="Services" && !servicesRestored){
                servicesRestored=true;
                var saved=Items.SelectMany(x=>x.Timeline).Where(e=>e.ServiceKeys!=null).ToArray();
                if(saved.Length>0){
                    var current=o.Entries.Values.Select(x=>x.Service).OfType<ServiceRegistration>()
                        .Distinct().ToDictionary(s=>s.Fingerprint);
                    foreach(var entry in saved)
                        entry.Services=entry.ServiceKeys!.Where(current.ContainsKey).Select(k=>current[k]).ToArray();
                }
            }
            Inventory.TryGetValue(o.Name,out var previous);
            Inventory[o.Name]=o.Entries.ToDictionary(x=>x.Key,x=>x.Value.Digest);
            var oldActions=TaskActions;
            if(tasks)TaskActions=o.Entries.Where(x=>x.Value.ActionDigest!=null).ToDictionary(x=>x.Key,x=>x.Value.ActionDigest!);
            if(previous==null)return null;
            var added=o.Entries.Where(x=>!previous.ContainsKey(x.Key)).ToArray();
            var changed=o.Entries.Where(x=>previous.TryGetValue(x.Key,out var old) && old!=x.Value.Digest).ToArray();
            int removed=previous.Keys.Count(k=>!o.Entries.ContainsKey(k));
            if(added.Length+changed.Length==0 && (!(tasks || rules) || removed==0))return null;
            var changes=new ChangeCounts(added.Length,changed.Length,removed,
                tasks?added.Concat(changed).Count(x=>x.Value.TaskClass=="windows_folder"):0,
                tasks?added.Concat(changed).Count(x=>x.Value.TaskClass=="other_folder"):0,
                tasks && changed.All(x=>oldActions.ContainsKey(x.Key) && x.Value.ActionDigest!=null)?
                    changed.Count(x=>oldActions[x.Key]!=x.Value.ActionDigest):null);
            string title=tasks || rules ? o.Name : o.Name=="Services" ? (added.Length>0?"New Windows service":"Service configuration changed") :
                (added.Length>0?"New startup application":"Startup application changed");
            var services=added.Concat(changed).Select(x=>x.Value.Service).OfType<ServiceRegistration>().Take(20).ToArray();
            string limit=services.Length==20 && added.Length+changed.Length>20?" Showing the first 20 services.":"";
            var result=Apply(new(Signal.Change,o.At,title,$"{added.Length} added · {changed.Length} modified · {removed} removed. {o.Detail}{limit}",
                Services:services.Length>0?services:null,Changes:changes),now);
            var row=Items.FirstOrDefault(x=>x.Title==title && x.Timeline.Any(e=>ReferenceEquals(e.Changes,changes)));
            if(row!=null)row.LocalNames.AddRange(added.Concat(changed).Where(x=>x.Value.Service==null && x.Value.Label.Length>0)
                .Take(10).Select(x=>x.Value.Label).Take(20-row.LocalNames.Count));
            if(row!=null)foreach(var e in added.Concat(changed).Take(12-row.RawDetails.Count))
                if(e.Value.Raw is string raw)row.RawDetails.Add(raw[..Math.Min(4096,raw.Length)]);
            return result;
        }
        if(o.Kind==Signal.Health){
            if(Seen.Contains(o.Key))return null;
            Seen.Add(o.Key);
            if(Seen.Count>512)Seen.RemoveAt(0);
            // Never jump over a manual decision, status change or priority change
            // to append a Defender failure to an earlier matching report.
            var previous=o.Identity?.SecurityReport==null?null:
                Items.FirstOrDefault(x=>x.At<=o.At && x.DefenderReport!=null);
            var recent=Items.FirstOrDefault(x=>x.Health && x.Title==o.Name && x.High==o.High &&
                x.Timeline.FirstOrDefault()?.Log?.Number==o.Log?.Number &&
                x.Timeline.FirstOrDefault()?.SecurityReport==o.Identity?.SecurityReport &&
                (o.Name!="Low virtual memory" || (o.Identity?.ProcessInstance!=null &&
                    x.Timeline.FirstOrDefault()?.Identity?.ProcessInstance==o.Identity.ProcessInstance)) &&
                (o.Identity?.SecurityReport!=null?
                    ReferenceEquals(x,previous) && x.Decision.Length==0:
                    x.Timeline.FirstOrDefault()?.Identity?.Group==o.Identity?.Group &&
                    x.Timeline.FirstOrDefault()?.Identity?.Provider==o.Identity?.Provider) &&
                x.At<=o.At && o.At-x.At<TimeSpan.FromMinutes(15));
            if(recent!=null){
                // Keep a reviewed reporting failure current while the identical
                // event repeats within this 15-minute capture window.
                bool repeat=recent.DefenderReport!=null && recent.Count>=3 &&
                    recent.Timeline[0].SecurityReport==o.Identity?.SecurityReport && recent.Verdict!=null;
                recent.Count++;
                if(repeat){
                    if(o.At>(recent.LastSeen??recent.At))recent.LastSeen=o.At;
                    if(recent.Timeline.Count<8)recent.Timeline.Add(new(o.At,o.Detail,o.Log){
                        Identity=o.Identity,SecurityReport=o.Identity?.SecurityReport});
                    recent.ReviewVersion=ReviewFacts.From(recent).Version();
                }else recent.Append(o);
                if(o.High || recent.Count!=3)return null;
                recent.Information=false;
                recent.Decision="";
                return now-o.At<TimeSpan.FromMinutes(2) ? recent.Id : null;
            }
        }
        if(o.Kind==Signal.Coverage){
            Coverage[o.Name]=new(o.At,o.Detail);
            if(o.Name=="Running apps" && o.Detail!="Unavailable"){
                LastCheck=o.At;
                long minute=o.At.ToUnixTimeSeconds()/60;
                if(!Minutes.Contains(minute))Minutes.Add(minute);
            }
            return null;
        }
        if(o.Kind==Signal.Snapshot){
            bool existed=Baselines.TryGetValue(o.Name,out string? old);
            Baselines[o.Name]=o.Key;
            if(!existed || old==o.Key)return null;
            o=o with {Raw=$"{o.Name} comparison\nPrevious digest {old}\nCurrent digest {o.Key}"};
        }
        if(o.Kind==Signal.Failure || o.Kind==Signal.SignIn){
            bool linked=false;
            if(o.Key.Length>0){
                if(!failures.TryGetValue(o.Key,out var times)){
                    if(failures.Count>=128)failures.Remove(failures.Keys.First());
                    failures[o.Key]=times=new();
                }
                while(times.Count>0 && times.Peek()<o.At.AddMinutes(-2))times.Dequeue();
                if(o.Kind==Signal.Failure){
                    times.Enqueue(o.At);
                    if(times.Count<5)return null;
                    if(times.Count>5)times.Dequeue();
                } else {
                    linked=times.Count>=5;
                    times.Clear();
                }
            }
            if(o.Kind==Signal.SignIn && linked)
                o=o with { Detail="Remote interactive sign-in after repeated failures from the same source.", High=true };
        }
        Finding? item;
        if(o.Kind is Signal.Signature or Signal.Outbound){
            if(!launches.TryGetValue(o.Key,out item) || o.At<item.At.AddSeconds(-2) ||
               o.At>item.At.AddMinutes(2) || item.Timeline.Any(x=>x.Text==o.Detail))return null;
            item.Append(o);
            if(o.Kind==Signal.Signature || item.High)return null;
            item.High=true;
            item.Decision="";
        } else {
            if(o.Kind==Signal.Launch && launches.ContainsKey(o.Key))return null;
            bool info=o.Kind==Signal.Gap || (o.Kind==Signal.Health && !o.High);
            item=o.Kind is Signal.Launch or Signal.Health or Signal.Patch ? null : Items.FirstOrDefault(f=>f.Title==o.Name &&
                (o.Services==null || f.Timeline.SelectMany(e=>e.Services).Intersect(o.Services).Any()) &&
                f.High==o.High && f.Open && now-f.At<TimeSpan.FromMinutes(15) && f.Timeline.Count<8);
            if(item!=null){
                item.Append(o);
                return null;
            }
            item=new(){Title=o.Name,At=o.At,High=o.High,Remote=o.Kind==Signal.Launch,Information=info,Health=o.Kind==Signal.Health};
            if(o.Kind==Signal.Patch)item.PatchKey=o.Key;
            item.Append(o);
            Items.Insert(0,item);
            if(Items.Count>1 && Items[1].At>o.At)Items.Sort((a,b)=>b.At.CompareTo(a.At));
            if(item.Remote) launches[o.Key]=item;
            Prune(now);
        }
        if(!item.Open || now-o.At>TimeSpan.FromMinutes(2))return null;
        string group=item.Title+":"+item.High;
        if(notified.TryGetValue(group,out var last) && now-last<TimeSpan.FromMinutes(15))return null;
        notified[group]=now;
        return item.Id;
    }

    public static EndpointHistory Sample(DateTimeOffset now)
    {
        var h=new EndpointHistory();
        h.Apply(new(Signal.Patch,now.AddHours(-4),"KB0000000 · 1 Windows CVE",
            "Example only · Installed 10.0.26100.100 · Fixed in 10.0.26100.200\nCVE-2099-00001","demo-fix",true,
            Raw:"Simulated Windows Update response\nKBArticleIDs = [0000000]\nIsInstalled = false"),now);
        h.LiveInventory["Services"]=["Sample Backup Agent","Sample Update Service"];
        h.LiveInventory["Startup apps"]=["Sample Drive Sync"];
        h.Apply(new(Signal.Health,now.AddMinutes(-50),"Storage error","System · Event 7 · Windows reported a disk error.","demo",true),now);
        h.Apply(new(Signal.Change,now.AddMinutes(-35),"New Windows service","One service registered. Check Services for the publisher and startup type.",
            Services:[ServiceRegistration.Parse("Sample Backup Agent",@"C:\Example\SampleBackup.exe")]),now);
        h.Items[0].RawDetails.Add("Example service registration\nImagePath = C:\\Example\\SampleBackup.exe\nStart = 2");
        h.Apply(new(Signal.Change,now.AddMinutes(-25),"New startup application","One new sign-in entry."),now);
        h.Items[0].LocalNames.Add("Sample Drive Sync");
        h.Items[0].RawDetails.Add("Example startup entry\nSample Drive Sync = C:\\Example\\DriveSync.exe");
        h.Apply(new(Signal.SignIn,now.AddHours(-2),"Remote interactive sign-in","Windows recorded a Remote Desktop sign-in."),now);
        h.Apply(new(Signal.Launch,now.AddMinutes(-1),"ScreenConnect","First seen in Downloads · product metadata match","example",
            Identity:EventIdentity.Create(null,image:@"C:\Example\Downloads\ScreenConnect.Client.exe",pid:4321)),now);
        h.Apply(new(Signal.Signature,now.AddSeconds(-55),"","Windows trusted the file signature offline.","example"),now);
        h.Apply(new(Signal.Outbound,now.AddSeconds(-48),"","Sysmon linked an outbound connection to this app. Remote control is unconfirmed.","example"),now);
        h.Items[0].RawDetails.Add("Example process observation\nPID 4321\nImage C:\\Example\\Downloads\\ScreenConnect.Client.exe");
        h.Items[0].Review="inspect";
        h.Items[0].Reason="Example · A remote tool made an outbound connection.";
        h.Items[0].Reference="Sample only";
        h.Items[0].ReviewVersion=ReviewFacts.From(h.Items[0]).Version();
        // Preview two gaps in the last day of app snapshots.
        for(int offset=1439;offset>0;offset--)
            if(offset is not (>=600 and <1020) and not (>=120 and <150))
                h.Minutes.Add(now.ToUnixTimeSeconds()/60-offset);
        h.Apply(new(Signal.Coverage,now,"Running apps","Sample inventory"),now);
        h.Apply(new(Signal.Coverage,now,"System health","Sample event log"),now);
        h.Apply(new(Signal.Coverage,now,"Services","Sample inventory"),now);
        return h;
    }
}

record MonitoringOptions(bool Enabled=false,bool Extended=false,bool RouterPaused=false,bool Agent=false,bool Patches=false,
    bool SearchReviews=false)
{
    [JsonIgnore] public bool ReviewEnabled=>Agent && SearchReviews;
}
