using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Perimeter;

record Counts([property:JsonRequired] ulong Drops, [property:JsonRequired] ulong NewPackets,
    [property:JsonRequired] ulong UploadMiB);
record Reading(DateTimeOffset At, string State, Counts Counts)
{
    public bool Alert => State is "local" or "local (learning)" or "sustained outbound spike";
    public bool Window => Alert || State is "normal" or "learning";
    public string Label => State switch
    {
        "local" => "Traffic anomaly",
        "local (learning)" => "Threshold exceeded during learning",
        "sustained outbound spike" => "Sustained outbound spike",
        "normal" => "Within baseline",
        "learning" => "Learning baseline",
        "resynchronizing" => "Synchronizing counters",
        "waiting for counters" => "Waiting for counters",
        _ => "Telemetry unavailable"
    };
}

record Incident(string ID, ulong Number, DateTimeOffset At, string Kind, string Severity);
record Report(Reading Latest, Reading[]? Alerts, string Cloud, string Review, DateTimeOffset? ReviewedAt,
    int Schema = 0, string? BootID = null, string? StreamID = null, ulong Sequence = 0,
    DateTimeOffset Heartbeat = default, string? DNS = null, Incident[]? Events = null,
    ulong DroppedEvents = 0, bool? JournalOK = null)
{
    public static string Describe(string? state) => state switch {
        "policy" => "DNS settings changed",
        "upstream" => "Upstream resolvers changed",
        "both" => "DNS settings and resolvers changed",
        "unavailable" => "DNS sensor unavailable",
        "unarmed" => "DNS baseline missing",
        "ok" => "DNS matches baseline",
        _ => "Legacy report"
    };

    public static Report Parse(string data, DateTimeOffset now)
    {
        if (data.Length > 32768) throw new InvalidDataException();
        var r = JsonSerializer.Deserialize<Report>(data) ?? throw new InvalidDataException();
        if (r.Latest == null || r.Cloud == null || r.Cloud.Length > 160 ||
            r.Review == null || r.Review.Length > 4096 || r.Alerts?.Length > 12 ||
            r.ReviewedAt > now.AddMinutes(1)) throw new InvalidDataException();
        foreach (var row in (r.Alerts ?? []).Prepend(r.Latest))
            if (row?.Counts == null || row.At == default || row.At > now.AddMinutes(1) ||
                row.At > r.Latest.At ||
                !(row.Window || row.State is "telemetry unavailable" or "resynchronizing" or "waiting for counters"))
                throw new InvalidDataException();
        if (r.Schema is not (0 or 2)) throw new InvalidDataException();
        if (r.Schema == 2)
        {
            if (string.IsNullOrEmpty(r.BootID) || string.IsNullOrEmpty(r.StreamID) ||
                r.Sequence == 0 || r.Heartbeat == default || r.Heartbeat > now.AddMinutes(1) ||
                r.JournalOK == null || Describe(r.DNS)=="Legacy report" || r.Events?.Length > 16)
                throw new InvalidDataException();
            ulong number=r.DroppedEvents;
            var ids=new HashSet<string>();
            foreach(var ev in r.Events ?? [])
                if(ev==null || string.IsNullOrEmpty(ev.ID) || !ids.Add(ev.ID) || ev.Number!=++number ||
                   ev.At==default || ev.At>now.AddMinutes(1) || Describe(ev.Kind)=="Legacy report" ||
                   ev.Severity is not ("info" or "warning" or "critical")) throw new InvalidDataException();
        }
        return r;
    }
}

record Notice(string Title, string Message, bool Warning = true);
record ServiceEvent(DateTimeOffset At, string Title, string Message, bool Warning=true);

sealed class Journal
{
    public string Source { get; set; } = "";
    public List<Reading> Rows { get; set; } = [];
    public List<ServiceEvent> Events { get; set; } = [];
    public Report? Last { get; set; }
    public string? Fault { get; set; }
    public bool CloudFault { get; set; }
    public DateTimeOffset LastWarning { get; set; }
    public string WarningKind { get; set; } = "";
    public DateTimeOffset LastSeen { get; set; }
    public List<string> SeenIds { get; set; } = [];
    public List<string> RetiredStreams { get; set; } = [];

    Notice? Integrity(Report report, DateTimeOffset now)
    {
        if(report.Schema!=2)return null;
        var previous=Last;
        Notice? notice=null;
        if(previous?.Schema==2 && previous.StreamID!=report.StreamID)
        {
            RetiredStreams.Insert(0,previous.StreamID!);
            RetiredStreams=RetiredStreams.Take(16).ToList();
            notice=Record(now,new(previous.BootID==report.BootID ? "Monitor restarted" : "Router restarted",
                "Checking a new stream of readings.",false));
        }
        ulong received=previous?.Events?.LastOrDefault()?.Number ?? previous?.DroppedEvents ?? 0;
        if(report.DroppedEvents>received)
            notice=Record(now,new("Event history gap","Some router events expired before collection."));
        if(report.JournalOK==false && previous?.JournalOK!=false)
            notice=Record(now,new("Router event storage unavailable","Recent warnings might be lost on restart."));
        int missed=0;
        foreach(var ev in report.Events ?? [])
        {
            if(SeenIds.Contains(ev.ID))continue;
            SeenIds.Add(ev.ID);
            if(ev.At < now.AddDays(-7))continue;
            var item=new Notice(Report.Describe(ev.Kind),ev.Kind=="ok" ? "Approved DNS settings are active." :
                "Review DNS integrity on the router.",ev.Severity!="info");
            Record(ev.At,item);
            if(ev.At < now.AddMinutes(-7))missed++;
            else if(item.Warning || notice==null)notice=item;
        }
        SeenIds=SeenIds.TakeLast(64).ToList();
        if(missed>0 && notice==null)
            notice=new("Earlier router events",$"{missed} earlier events are available in Perimeter.",false);
        return notice;
    }

    // Keep transitions separate from traffic. Outages must not suppress a subsequent spike.
    Notice Record(DateTimeOffset now, Notice notice)
    {
        Events.Insert(0,new(now,notice.Title,notice.Message,notice.Warning));
        Events = Events.Where(x => x.At >= now.AddDays(-7)).Take(100).ToList();
        return notice;
    }

    public Notice? Failed(string problem, DateTimeOffset now)
    {
        if (Fault == problem) return null;
        Fault = problem;
        return Record(now,new("Router reporting interrupted", problem));
    }

    public Notice? Accept(Report report, DateTimeOffset now)
    {
        if(Last?.Schema==2 && (report.Schema!=2 || RetiredStreams.Contains(report.StreamID!) ||
            (Last.StreamID==report.StreamID && report.Sequence<Last.Sequence)))
            return Failed("Report sequence went backwards. Verify the router.",now);
        if(report.Schema==2 && now-report.Heartbeat>TimeSpan.FromSeconds(40))
            return Failed("The monitoring heartbeat is stale.",now);
        var integrity=Integrity(report,now);
        var latest = report.Latest;
        var cutoff = now.AddDays(-7);
        var newAlerts = (report.Alerts ?? []).Append(latest)
            .Where(r => r.Alert && r.At > now.AddMinutes(-7) && !Rows.Any(x => x.At == r.At))
            .OrderByDescending(r => r.At).ToList();
        Rows = Rows.Concat(report.Alerts ?? []).Append(latest)
            .Where(r => r.Window && r.At >= cutoff).DistinctBy(r => r.At)
            .OrderBy(r => r.At).TakeLast(2016).ToList();
        Last = report;
        LastSeen = now;
        Events.RemoveAll(x => x.At < cutoff);
        if (now - latest.At > TimeSpan.FromMinutes(7) || latest.State == "telemetry unavailable")
        {
            var outage=Failed(latest.State=="telemetry unavailable" ? "The router cannot read its traffic counters." :
                "The latest router reading is over seven minutes old.",now);
            return integrity?.Warning==true ? integrity : outage ?? integrity;
        }
        bool recovered = Fault != null;
        Fault = null;
        bool cloudIssue = report.Cloud is "ChatGPT authorization unavailable" or "ChatGPT request failed"
            or "account or budget state unavailable" or "synthetic verification required";
        bool cloudChanged = cloudIssue && !CloudFault;
        CloudFault = cloudIssue;
        Notice? change = recovered ? Record(now,new("Router reporting restored", "Fresh readings are available.", false)) : null;
        if (cloudChanged) change=Record(now,new("Review unavailable", "Local monitoring continues. Check the review status."));
        if(integrity?.Warning==true)return integrity;
        if (newAlerts.FirstOrDefault() is Reading alert && (WarningKind != alert.State ||
            now - LastWarning >= TimeSpan.FromMinutes(15)))
        {
            LastWarning = now;
            WarningKind = alert.State;
            return new(alert.Label, "Open Perimeter to review the latest network readings.");
        }
        return change ?? integrity;
    }
}

record Settings(string Address, string Fingerprint, string Password, string Username="perimeter-report");

sealed class Storage(string directory)
{
    public T? Read<T>(string name) where T : class
    {
        string path = Path.Combine(directory, name);
        if (!File.Exists(path)) return null;
        byte[] data = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        return JsonSerializer.Deserialize<T>(data) ?? throw new InvalidDataException();
    }

    public void Write(string name, object data)
    {
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, name);
        byte[] bytes = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(data), null, DataProtectionScope.CurrentUser);
        File.WriteAllBytes(path + ".tmp", bytes);
        File.Move(path + ".tmp", path, true);
    }

    public void Forget()
    {
        foreach (var file in new[] { "account", "journal", "account.tmp", "journal.tmp" })
            if (Directory.Exists(directory)) File.Delete(Path.Combine(directory, file));
    }
    public void ClearWindows()
    {
        foreach(var file in new[]{"windows-events","windows-events.tmp"})
            File.Delete(Path.Combine(directory,file));
    }
}
