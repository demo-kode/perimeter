using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Perimeter;

public partial class Dashboard
{
    internal void ShowNotifications(bool enabled)
    {
        Notifications.IsChecked=enabled;
        TestNotification.IsEnabled=enabled;
    }

    internal Action? ToggleMonitor, ToggleRouter, ClearLocal, ToggleExtended;
    internal Action<WindowsIncident,string>? Decision;
    internal Action? ToggleAgent, TogglePatches, RunPatches;
    void AgentClick(object sender,RoutedEventArgs e)=>ToggleAgent?.Invoke();
    void PatchesClick(object sender,RoutedEventArgs e)=>TogglePatches?.Invoke();
    void PatchesNow(object sender,RoutedEventArgs e)=>RunPatches?.Invoke();
    EndpointHistory? history;
    sealed record Entry(Guid Id,string Title,string Caption,string Time,Brush Ink,Geometry Symbol);
    sealed record Occurrence(Guid Id,string Time,string Count,string Source);
    WindowsIncident[] incidents=[];
    WindowsIncident? Current=>Recent.SelectedItem is Entry row?incidents.FirstOrDefault(i=>i.Latest.Id==row.Id):null;

    Geometry SymbolFor(Finding item)
    {
        string key=item.Remote?"remote":item.Health?"health":item.PatchKey!=null?"shield":
            item.Title.Contains("startup",StringComparison.OrdinalIgnoreCase)?"startup":
            item.Title.Contains("service",StringComparison.OrdinalIgnoreCase)?"service":
            item.Title.Contains("sign-in",StringComparison.OrdinalIgnoreCase)?"login":"event";
        return (Geometry)Resources[key];
    }
    static Visibility ShowIf(bool visible)=>visible?Visibility.Visible:Visibility.Collapsed;
    Brush Priority(Finding f)=>!f.Warning ? Muted : f.Urgent ? (Brush)Resources["Danger"] : Amber;
    bool reviewsEnabled;
    int page;
    bool updating;
    Guid? shown;
    internal void Page(int index,Guid? selected=null)
    {
        page=index;
        PcView.Visibility=ShowIf(index!=1);
        RouterView.Visibility=ShowIf(index==1);
        DailyPanel.Visibility=ShowIf(index==2);
        OptionsPanel.Visibility=ShowIf(index==3);
        Button[] tabs=[ThisPC,Network,Summary,OptionsTab];
        for(int i=0;i<tabs.Length;i++){
            tabs[i].Tag=i==index?"active":null;
            System.Windows.Automation.AutomationProperties.SetItemStatus(tabs[i],i==index?"Selected":"");
        }
        UpdateHeader();
        if(selected!=null){
            Filter.SelectedIndex=history?.Items.Any(f=>f.Id==selected && f.Warning)==true?1:0;
            Populate(selected);
            if(Recent.SelectedItem!=null)Recent.ScrollIntoView(Recent.SelectedItem);
            if(Occurrences.SelectedIndex>0){
                HistoryPanel.IsExpanded=true;
                Occurrences.ScrollIntoView(Occurrences.SelectedItem);
            }
        }
    }
    bool showEnable;
    string activityTitle="This PC";
    void UpdateHeader()
    {
        MonitorTitle.Text=page switch {2=>"Daily report",3=>"Settings",_=>activityTitle};
        Enable.Visibility=ShowIf(showEnable && page!=3);
        bool firstRun=showEnable && history?.Items.Count==0;
        FirstRun.Visibility=ShowIf(page==0 && firstRun);
        Activity.Visibility=ShowIf(page==0 && !firstRun);
    }
    void OptionsClick(object sender,RoutedEventArgs e)=>Page(3);
    void PcClick(object sender,RoutedEventArgs e)=>Page(0);
    void NetworkClick(object sender,RoutedEventArgs e)=>Page(1);
    void SummaryClick(object sender,RoutedEventArgs e)=>Page(2);
    void PauseRouterClick(object sender,RoutedEventArgs e)=>ToggleRouter?.Invoke();
    void ClearClick(object sender,RoutedEventArgs e)=>ClearLocal?.Invoke();
    void MonitorClick(object sender,RoutedEventArgs e)=>ToggleMonitor?.Invoke();
    void ExtraClick(object sender,RoutedEventArgs e)=>ToggleExtended?.Invoke();
    void FilterChanged(object sender,SelectionChangedEventArgs e){if(history!=null)Populate(null);}
    void InventoryChanged(object sender,SelectionChangedEventArgs e)=>ShowInventory();
    void ShowInventory()
    {
        if(history==null)return;
        string name=InventoryGroup.SelectedIndex==1?"Services":"Startup apps";
        InventoryRows.ItemsSource=history.LiveInventory.TryGetValue(name,out var names)?
            names.Length>0?names:new[]{"No entries found."}:new[]{"No current inventory available."};
    }
    void SelectionChanged(object sender,SelectionChangedEventArgs e)
    {
        if(!updating)SetHistory(null);
    }
    Finding? Selected=>Current is WindowsIncident group && Occurrences.SelectedItem is Occurrence row?
        group.Members.FirstOrDefault(x=>x.Id==row.Id)??group.Latest:Current?.Latest;
    void OccurrenceChanged(object sender,SelectionChangedEventArgs e)=>ShowEvidence();
    void SetHistory(Guid? selected)
    {
        var group=Current;
        var rows=group?.Members.Select(f=>new Occurrence(f.Id,Local(f.At),
            $"{f.Count} event{(f.Count==1?"":"s")}",f.SharedReview?"Prior review":f.Label)).ToArray()??[];
        bool multiple=rows.Length>1;
        if(!multiple || !rows.Any(x=>x.Id==shown))HistoryPanel.IsExpanded=false;
        HistoryPanel.Visibility=ShowIf(multiple);
        HistoryPanel.Header=multiple?$"History   ·   {group!.Events} events in {rows.Length} reports":"History";
        updating=true;
        try {
            if(!Occurrences.Items.Cast<Occurrence>().SequenceEqual(rows))Occurrences.ItemsSource=rows;
            Occurrences.SelectedItem=rows.FirstOrDefault(x=>x.Id==selected)??rows.FirstOrDefault();
        } finally {updating=false;}
        ShowEvidence();
    }
    void ReviewedClick(object sender,RoutedEventArgs e)
    {
        if(Current is WindowsIncident group)Decision?.Invoke(group,group.Latest.Open?"Reviewed":"");
    }
    void ExpectedClick(object sender,RoutedEventArgs e)
    {
        if(Current is WindowsIncident group)Decision?.Invoke(group,"Expected");
    }

    internal void DisplayLocal(EndpointHistory h,MonitoringOptions options,Journal router,bool preview,string? warning,DateTimeOffset now)
    {
        bool changedHistory=history!=h;
        history=h;
        reviewsEnabled=preview || options.ReviewEnabled;
        if(changedHistory)Filter.SelectedIndex=preview?0:1;
        var today=h.Items.Where(x=>x.At>=now.AddDays(-1)).ToList();
        var heads=WindowsIncident.Group(h.Items).Select(i=>i.Latest).ToArray();
        var daily=WindowsIncident.Group(today).Select(i=>i.Latest).ToArray();
        var open=heads.Count(x=>x.Warning);
        var waiting=heads.Count(x=>x.Pending);
        long firstMinute=now.ToUnixTimeSeconds()/60-1439;
        int[] hours=new int[24];
        foreach(long minute in h.Minutes.Distinct())
            if(minute>=firstMinute && minute<firstMinute+1440)hours[(minute-firstMinute)/60]++;
        int minutes=hours.Sum();
        Hours.ItemsSource=hours.Select((count,i)=>new {
            Minutes=count,Caption=$"{Local(DateTimeOffset.FromUnixTimeSeconds((firstMinute+i*60)*60))}   ·   {count} of 60 minutes observed"
        }).ToArray();
        bool stale=options.Enabled && now-h.LastCheck>TimeSpan.FromSeconds(30);
        string last=h.LastCheck==default?"No snapshot yet":$"Last snapshot {Local(h.LastCheck)}";
        int high=heads.Count(x=>x.Urgent);
        var limited=h.Coverage.Where(s=>s.Value.Text.StartsWith("Unavailable") || s.Value.Text.StartsWith("Incomplete"))
            .Select(s=>s.Key).Order().ToArray();
        showEnable=!preview && !options.Enabled;
        activityTitle=$"{open} warning{(open==1?"":"s")}"+(high>0?$"  ·  {high} high priority":"")+
            (waiting>0?$"  ·  {waiting} pending":"");
        MonitorStatus.Text=preview?"Sample data   ·   Reviews stay in this preview":
            !options.Enabled?(h.Items.Count==0?"Monitoring is off":"Monitoring off   ·   Saved activity only"):
            stale?"Waiting for Windows checks   ·   "+last:"Monitoring on   ·   "+last;
        if(!preview && options.Enabled && limited.Length!=0)
            MonitorStatus.Text+="   ·   Limited coverage in Daily report";
        if(options.Enabled && !preview){
            if(!reviewsEnabled)MonitorStatus.Text="Windows alerts paused · Enable AI review in Settings";
            else if(h.Coverage.TryGetValue("Codex review",out var status))
                MonitorStatus.Text+="   ·   "+status.Text;
        }
        if(warning!=null)MonitorStatus.Text+="   ·   "+warning;
        MonitorStatus.Foreground=warning!=null || !preview && (stale || limited.Length>0) ? Amber:Muted;
        UpdateHeader();
        MonitorButton.Content=options.Enabled?"Stop monitoring":"Enable monitoring";
        MonitorButton.IsEnabled=Extended.IsEnabled=ClearHistory.IsEnabled=!preview;
        Extended.IsChecked=options.Extended;
        Agent.IsChecked=options.ReviewEnabled;
        Patches.IsChecked=options.Patches;
        Agent.IsEnabled=Patches.IsEnabled=!preview;
        CheckPatches.Visibility=ShowIf(!preview && options.Patches && options.Enabled);
        ValidationStatus.Text=preview?"Example evidence · No reviews or update checks are sent from this preview":
            !options.Enabled && (options.Patches || options.ReviewEnabled)?"Optional checks start when you enable Windows monitoring.":
            string.Join("    ·    ",new[]{"Codex review","Windows CVEs"}.Where(h.Coverage.ContainsKey)
                .Select(k=>k+" · "+h.Coverage[k].Text));
        ValidationStatus.Visibility=ShowIf(ValidationStatus.Text.Length>0);
        PauseRouter.Visibility=ShowIf(!preview && router.Source!="");
        PauseRouter.Content=options.RouterPaused?"Resume router":"Pause router";
        int pending=daily.Count(x=>x.Warning);
        Unresolved.Text=pending.ToString();
        Unresolved.Foreground=pending>0?Amber:Teal;
        RemoteCount.Text=today.Count(x=>x.Remote).ToString();
        HealthCount.Text=h.Coverage.Any(s=>s.Key.EndsWith("health") && s.Value.Text.StartsWith("Reading")) || today.Any(x=>x.Health)
            ?today.Where(x=>x.Health).Sum(x=>x.Count).ToString():"—";
        Observed.Text=$"{minutes/60}h {minutes%60:00}m";
        string gateway=preview?"Sample data":router.Source==""?"Unpaired":options.RouterPaused?"Paused":router.Fault??router.Last?.Latest.Label??"Waiting";
        DayText.Text=$"Windows   ·   {daily.Length} incidents   ·   {daily.Count(x=>x.Urgent)} high priority   ·   {daily.Count(x=>x.Pending)} pending   ·   {daily.Count(x=>x.Verdict=="insufficient")} inconclusive\n"+
            $"Router   ·   {gateway}"+(preview || router.Source!="" ?
            $"   ·   {router.Rows.Count(r=>r.At>=now.AddDays(-1)&&r.Alert)} traffic alerts   ·   {router.Events.Count(r=>r.At>=now.AddDays(-1)&&r.Warning)} warnings":"");
        CoverageSummary.Text=showEnable?"Windows monitoring is off. This report only includes saved activity.":
            limited.Length>0?"Limited data from "+string.Join(", ",limited)+".":
            h.Coverage.Count==0?"Waiting for source information.":"Observed time counts minutes with a successful app check. Sleep and time outside Perimeter leave gaps.";
        if(!preview && options.Enabled && h.Coverage.TryGetValue("Windows CVEs",out var patches))
            CoverageSummary.Text+="\nWindows CVEs   ·   "+patches.Text;
        Loss.Visibility=ShowIf(h.Dropped!=0 || h.ExpiredEarly!=0);
        Loss.Text=$"{h.Dropped} dropped items or truncated batches   ·   {h.ExpiredEarly} events removed early";
        CoverageRows.ItemsSource=h.Coverage.OrderBy(x=>x.Key).Select(x=>new {
            Name=x.Key,Status=x.Value.Text,Time=x.Value.At.ToLocalTime().ToString("MMM d, HH:mm:ss")
        }).ToArray();
        CoverageText.Text=(!options.Extended && !preview?"Security and Sysmon checks are off. ":"")+
            "App checks cover this session only. Disabled auditing can leave gaps in readable logs. Health logs may include earlier events. Router activity cannot identify an app.";
        if(options.RouterPaused && !preview && router.Source!="")Footer.Text="Router reporting paused · Displaying saved readings";
        ShowInventory();
        Populate(HistoryPanel.IsExpanded || Technical.IsExpanded ? Selected?.Id : Current?.Latest.Id,refresh:true);
    }
    void Populate(Guid? selected,bool refresh=false)
    {
        if(history==null)return;
        incidents=WindowsIncident.Group(history.Items.Where(x=>Filter.SelectedIndex switch {
            1=>x.Warning,2=>x.Health,3=>x.Remote,4=>x.PatchKey!=null,5=>x.Pending,
            6=>x.Verdict=="normal",7=>x.Verdict=="insufficient",8=>x.Quiet,_=>true
        }));
        var rows=incidents.Select(group=>{
            var x=group.Latest;
            string suffix=group.Members.Length>1?$" · {group.Events} events":x.Count>1?$" × {x.Count}":"";
            return new Entry(x.Id,ActivityTitle(x),x.Label+suffix,Local(x.LastSeen??x.At),Priority(x),SymbolFor(x));
        }).ToArray();
        var target=incidents.FirstOrDefault(i=>i.Members.Any(f=>f.Id==selected));
        updating=true;
        try {
            if(!Recent.Items.Cast<Entry>().SequenceEqual(rows))Recent.ItemsSource=rows;
            Recent.SelectedItem=rows.FirstOrDefault(x=>x.Id==target?.Latest.Id)??rows.FirstOrDefault();
        } finally {updating=false;}
        SetHistory(refresh && !HistoryPanel.IsExpanded && !Technical.IsExpanded?null:selected);
    }

    internal static string ActivityTitle(Finding item)
    {
        if(item.DefenderReport is string state)return $"Defender status report failed · {state}";
        var service=item.Timeline.SelectMany(e=>e.Services).FirstOrDefault();
        if(service!=null)return (item.Title=="New Windows service"?"New service":item.Title)+" · "+service.Name;
        var identity=item.Timeline.Select(e=>e.Identity).FirstOrDefault(i=>i?.Summary.Length>0);
        if(item.Remote && identity?.Summary.IndexOf(" · PID ",StringComparison.Ordinal) is int start && start>0)
            return item.Title+identity.Summary[start..];
        var name=identity?.Summary??item.LocalNames.FirstOrDefault()??
            item.Timeline.Select(e=>e.Identity?.Provider).FirstOrDefault(p=>!string.IsNullOrEmpty(p));
        if(!string.IsNullOrEmpty(name))return item.Title+" · "+name;
        var log=item.Timeline.FirstOrDefault()?.Log;
        return log==null?item.Title:$"{item.Title} · {log.Channel} {log.Number}";
    }

    static string Describe(Finding item)
    {
        string first=item.Timeline.FirstOrDefault()?.Text??"";
        if(item.Closed)return item.Timeline.LastOrDefault()?.Text??"This update no longer matches.";
        if(item.DefenderReport is string state)
            return $"Security Center failed to report Defender as {state}. This report covers {item.Count} event{(item.Count==1?"":"s")}.";
        if(item.Title is "Scheduled tasks" or "Inbound firewall rules"){
            var changes=ReviewFacts.From(item).Changes;
            if(changes==null)return first+" The earlier comparison did not record individual changes.";
            string details=$"{changes.Added} added · {changes.Modified} modified · {changes.Removed} removed";
            if(changes.Modified>0 && changes.EditedTaskActions is int actions)
                details+=$"\nTask action definitions changed in {actions} of {changes.Modified} edits.";
            if(item.Title=="Scheduled tasks" && item.LocalNames.Count>0)
                details+="\n"+string.Join(", ",item.LocalNames.Take(3));
            return details;
        }
        if(item.PatchKey!=null)return "Windows Update offered a missing security fix for this build. See Technical details for the affected versions and CVE IDs.";
        if(item.Remote){
            if(item.High)return "This app connected out. Windows cannot confirm screen control.";
            if(first.Contains("name only",StringComparison.OrdinalIgnoreCase) || first.Contains("name match only"))
                return "A process name matched a remote support tool. Its identity and any remote access are unconfirmed.";
            return "Perimeter detected a possible remote support tool. Its presence alone cannot confirm screen control.";
        }
        var services=item.Timeline.SelectMany(e=>e.Services).Distinct().ToArray();
        if(services.Length>0)return services[0].Description+
            (services.Length>1?$"\n{services.Length-1} more in Technical details":"");
        if(item.LocalNames.Count!=0)return string.Join(", ",item.LocalNames.Take(3))+
            (item.LocalNames.Count>3?$" and {item.LocalNames.Count-3} more":"");
        if(item.Health){
            string summary=first.Contains(" · Record ")?$"Windows logged this issue in the {first.Split(" · ")[0]}.":first.Split(" · ").Last();
            return summary+(item.Count>1?$" Observed {item.Count} times.":"");
        }
        return first;
    }

    static string FormatEvidence(Evidence e)
    {
        string source=e.Log is LogPointer log && !e.Text.Contains($" · Event {log.Number} · Record {log.Record}")?
            $"   {log.Channel} · Event {log.Number} · Record {log.Record}":"";
        string services=e.Services.Length>0?"\n"+string.Join("\n",e.Services.Select(s=>s.Description)):
            e.ServiceKeys!=null || e.Log is { Channel:"System",Number:7045 }?"\nService details unavailable.":"";
        string identity=e.Identity!=null && e.Services.Length==0?"\n"+e.Identity.Description:"";
        return $"{e.At.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}{source}\n{e.Text}{services}{identity}";
    }

    void ShowEvidence()
    {
        if(updating)return;
        var item=Selected;
        if(shown!=item?.Id){
            Technical.IsExpanded=false;
            ReportPane.ScrollToTop();
            shown=item?.Id;
        }
        Level.Text=item==null?"This PC":item.Label+"   ·   "+(item.PatchKey!=null?"Windows Update":
            item.Health?"System health":item.Remote?"Remote support":"Windows");
        Level.Foreground=item==null?Muted:Priority(item);
        EventTime.Text=item==null?"":Local(item.At);
        bool warnings=Filter.SelectedIndex==1;
        Subject.Text=item!=null?ActivityTitle(item):warnings?"No reviewed warnings":Filter.SelectedIndex!=0?"No matching activity":showEnable?"Monitor this PC":"No activity recorded";
        var identity=item?.Timeline.Select(e=>e.Identity).FirstOrDefault(i=>i?.Summary.Length>0);
        string? check=item?.Check?.Describe(item);
        What.Text=item!=null?Describe(item)+(identity?.Detail.Length>0 && item.DefenderReport==null && !item.Timeline.Any(e=>e.Services.Length>0)?"\n"+identity.Detail:"")+
            (!string.IsNullOrEmpty(check)?"\n"+check:item.DefenderReport!=null?" The event alone cannot establish protection status.":""):
            warnings && !reviewsEnabled?"Enable AI review in Settings. Choose All activity to see unreviewed events.":
            warnings?"Choose Health checked for reports quieted by a local check, or Pending AI for events awaiting review.":
            Filter.SelectedIndex!=0?"Choose All activity to see other reports.":
            showEnable?"Enable monitoring to watch for remote support tools, new services, startup changes and system errors. Review optional checks in Settings.":
            "New findings appear here. Open Daily report to see which sources are available.";
        AdvicePanel.Visibility=ShowIf(item?.Warning==true);
        Guidance.Text=item?.Advice??"";
        Technical.Visibility=ShowIf(item!=null);
        string evidence=item==null?"":string.Join("\n\n",item.Timeline.Select(FormatEvidence));
        if(item!=null && item.LocalNames.Count>0)evidence+="\n\nThis session only   ·   "+string.Join(", ",item.LocalNames);
        if(EvidenceText.Text!=evidence)EvidenceText.Text=evidence;
        Opinion.Text=item?.Verdict!=null?(item.SharedReview?"Prior AI review for this recurring issue   ·   ":"AI review   ·   ")+item.Reason+
            (string.IsNullOrEmpty(item.Reference)?"":"\nReference   "+item.Reference):
            item?.Pending==true?(reviewsEnabled?"Awaiting a matching web lookup and AI review.":"AI review is off. Enable it in Settings."):"";
        Opinion.Visibility=ShowIf(Opinion.Text.Length>0);
        Actions.Visibility=ShowIf(item!=null && !item.Information && !item.Closed);
        Expected.Visibility=ShowIf(item?.Open==true && item.PatchKey==null);
        Raw.Visibility=ShowIf(item!=null && (item.RawDetails.Count!=0 || item.Timeline.Any(e=>e.Log!=null)));
        bool grouped=Current?.Members.Length>1;
        Review.Content=item?.Open==true?(grouped?"Mark all reviewed":"Mark reviewed"):"Undo review";
        Expected.Content=grouped?"All expected":"I expected this";
        Disclaimer.Text=grouped?$"Applies to all {Current!.Members.Length} reports in this incident.":"Review only changes this report’s status.";
    }
}
