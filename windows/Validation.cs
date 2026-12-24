using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;

namespace Perimeter;

sealed partial class Program
{
    CancellationTokenSource validation=new();
    DateTimeOffset nextAgent,nextPatch,nextHealth;
    bool reviewing,checking;
    void BindValidation()
    {
        bool Confirm(string text)=>MessageBox.Show(window,text,"Optional checks on this PC",
            MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
        window.ToggleAgent=()=>{
            if(!options.ReviewEnabled && !Confirm("Use this PC’s Codex ChatGPT plan and web search to check Windows activity before warning you? Up to 48 batches per rolling day, spaced 30 minutes apart, include public event or KB numbers, known product and component labels, operation categories, change counts, signature and folder types. Defender checks, memory readings, private names, commands, paths, PIDs and logs stay local. Reviews may be wrong. Pending and inconclusive items stay visible without alerts.")){ Render();return; }
            ChangeOptions(options with {Agent=!options.ReviewEnabled,SearchReviews=!options.ReviewEnabled});
            ResetValidation();
            Render();
        };
        window.TogglePatches=()=>{
            if(!options.Patches && !Confirm("Check Windows Update and retrieve Microsoft’s current and previous monthly security bulletins daily? Checks use your configured update service and internet access. Perimeter does not install updates. Coverage is limited to supported Windows builds.")){ Render();return; }
            ChangeOptions(options with {Patches=!options.Patches});
            ResetValidation();
            Render();
        };
        window.RunPatches=()=>{
            if(sensor!=null && options.Patches && !checking)_=CheckPatches(validation.Token);
        };
    }
    void ResetValidation()
    {
        validation.Cancel();
        validation.Dispose();
        validation=new();
        reviewing=false;
        nextHealth=default;
        foreach(var f in local.Items)f.Check=null;
        local.Coverage.Remove("Codex review");
        local.Coverage.Remove("Windows CVEs");
        var now=DateTimeOffset.UtcNow;
        nextAgent=now.AddSeconds(15);
        nextPatch=local.PatchChecked.AddHours(24);
        if(options.ReviewEnabled && options.Enabled)local.Coverage["Codex review"]=new(now,"Waiting for new evidence");
        if(options.Patches && options.Enabled && nextPatch>now)
            local.Coverage["Windows CVEs"]=new(local.PatchChecked,local.PatchStatus);
    }
    void ScheduleValidation(DateTimeOffset now)
    {
        if(options.Patches && !checking && now>=nextPatch)_=CheckPatches(validation.Token);
        if(options.ReviewEnabled && !reviewing && (now>=nextAgent || now>=nextHealth))_=ReviewWindows(validation.Token);
    }
    async Task CheckPatches(CancellationToken token)
    {
        checking=true;
        nextPatch=DateTimeOffset.UtcNow.AddHours(1);
        local.Coverage["Windows CVEs"]=new(DateTimeOffset.UtcNow,"Checking applicability…");
        Render();
        try {
            var result=await Task.Run(()=>PatchMonitor.Check(token),token);
            if(token.IsCancellationRequested)return;
            var now=DateTimeOffset.UtcNow;
            PatchMonitor.Reconcile(local,result,now);
            local.PatchStatus=result.Status;
            local.PatchChecked=now;
            local.Coverage["Windows CVEs"]=new(now,result.Status);
            nextPatch=now.AddHours(24);
            SaveLocal();
        } catch(Exception e){
            if(!token.IsCancellationRequested)local.Coverage["Windows CVEs"]=new(DateTimeOffset.UtcNow,e switch {
                PlatformNotSupportedException=>"Unavailable · unsupported Windows product",
                InvalidOperationException=>"Incomplete · check Windows Update and pending restarts",
                _=>"Unavailable · check Windows Update or catalog access"
            });
        } finally {
            checking=false;
            if(!token.IsCancellationRequested)Render();
        }
    }
    internal static (Finding Item,ReviewFacts Facts)[] Candidates(EndpointHistory history,DateTimeOffset now)=>
        history.Items.Where(f=>f.Pending && f.At>=now.AddDays(-7))
            .OrderBy(f=>f.LastAttempt).ThenByDescending(f=>f.High).ThenBy(f=>f.At)
            .DistinctBy(f=>f.DefenderReport is string state && f.Count>=3?$"Defender/{state}/{f.High}":f.Id.ToString())
            .Take(AgentReview.BatchSize).Select(f=>(f,ReviewFacts.From(f))).ToArray();

    internal static bool AcceptReview(Finding item,ReviewFacts facts,Assessment result)
    {
        if(!item.Pending)return false;
        var current=ReviewFacts.From(item);
        if(current!=facts && !WindowsIncident.SameReport(facts,current))return false;
        item.Review=result.Verdict;
        item.Reason=result.Reason;
        item.Reference=result.Reference;
        item.ReviewVersion=current.Version();
        item.SharedReview=false;
        return true;
    }
    internal static bool TakeWarning(Finding item)
    {
        if(!item.Warning || item.Warned && (!item.Urgent || item.WarnedUrgent))return false;
        item.Warned=true;
        item.WarnedUrgent|=item.Urgent;
        return true;
    }
    static bool NeedsHealth(Finding f)=>HealthCheck.ProtectionReport(f) || HealthCheck.MemoryReport(f);

    async Task CheckHealth(Finding[] items,CancellationToken token)
    {
        if(items.Length==0)return;
        bool? protection=null;
        if(items.Any(HealthCheck.ProtectionReport))
            protection=await ProtectionProbe.ReadAsync(token);
        token.ThrowIfCancellationRequested();
        int? commit=items.Any(HealthCheck.MemoryReport)?HealthCheck.ReadCommit():null;
        var at=DateTimeOffset.UtcNow;
        var check=new HealthCheck(at,protection,commit,at.AddMilliseconds(-Environment.TickCount64));
        foreach(var item in items)if(item.Open)item.Check=check;
        nextHealth=at+ReviewBudget.Interval;
    }

    void NotifyReviewed(Finding[] warnings)
    {
        if(warnings.Length==0)return;
        demo=null;sampleLocal=null;
        var incidents=WindowsIncident.Group(warnings);
        var first=incidents.Select(x=>x.Latest).OrderByDescending(x=>x.Urgent).First();
        Toast(new($"Perimeter · {incidents.Length} reviewed warning{(incidents.Length==1?"":"s")}",
            Dashboard.ActivityTitle(first)),0,first.Id);
    }

    async Task ReviewWindows(CancellationToken token)
    {
        var now=DateTimeOffset.UtcNow;
        reviewing=true;
        void Status(string status)=>local.Coverage["Codex review"]=new(DateTimeOffset.UtcNow,status);
        try {
            // Check existing assessments even during quota waits. Never charge a
            // review slot just to read local health or to process an empty queue.
            if(now>=nextHealth){
                nextHealth=now+ReviewBudget.Interval;
                var existing=local.Items.Where(f=>f.Open && NeedsHealth(f) && f.Verdict=="inspect").ToArray();
                await CheckHealth(existing,token);
                var alerts=existing.Where(TakeWarning).ToArray();
                if(alerts.Length>0){SaveLocal();NotifyReviewed(alerts);}
                now=DateTimeOffset.UtcNow;
            }
            if(now<nextAgent)return;
            nextAgent=now.AddSeconds(30);
            if(WindowsIncident.ReuseWarnings(local,now))SaveLocal();
            var batch=Candidates(local,now);
            if(batch.Length==0)return;
            if(!File.Exists(AgentReview.Executable)){
                Status("Unavailable · install the per-user Codex CLI");
                nextAgent=now.AddMinutes(15);
                return;
            }
            var budget=store.Read<ReviewBudget>("review-budget")??new ReviewBudget(DateTimeOffset.MinValue);
            if(now<budget.Next(now)){
                nextAgent=budget.Next(now);
                Status($"Next eligible batch {nextAgent.ToLocalTime():MMM d HH:mm}");
                return;
            }
            // Persist the reservation before launching, including on failure.
            budget=budget.Reserve(now);
            nextAgent=budget.Next(now);
            store.Write("review-budget",budget);
            foreach(var entry in batch)entry.Item.LastAttempt=now;
            SaveLocal();
            Status($"Reviewing {batch.Length} with web search…");
            Render();
            var results=await AgentReview.Run(batch.Select(x=>x.Facts).ToArray(),token);
            if(token.IsCancellationRequested)return;
            var check=batch.Where((row,i)=>results[i]?.Verdict=="inspect" && row.Item.Pending &&
                NeedsHealth(row.Item)).Select(row=>row.Item).ToArray();
            var warnings=new System.Collections.Generic.List<Finding>();
            if(check.Length!=0){
                // Renew all eligible rows together so a new assessment never
                // postpones another incident's health check.
                var existing=local.Items.Where(f=>f.Open && NeedsHealth(f) && f.Verdict=="inspect").ToArray();
                await CheckHealth([..existing,..check],token);
                warnings.AddRange(existing.Where(TakeWarning));
            }
            int accepted=0;
            for(int i=0;i<batch.Length;i++){
                var (item,facts)=batch[i];
                if(!local.Items.Contains(item) || results[i] is not { } result || !AcceptReview(item,facts,result))continue;
                if(TakeWarning(item))warnings.Add(item);
                accepted++;
            }
            WindowsIncident.ReuseWarnings(local,DateTimeOffset.UtcNow);
            SaveLocal();
            NotifyReviewed(warnings.ToArray());
            Status((accepted==0?"Incomplete · no matching lookup results":$"{accepted} reviewed")+
                $" · next eligible batch {nextAgent.ToLocalTime():MMM d HH:mm}");
        } catch(Exception e){
            if(!token.IsCancellationRequested){
                var problem=e is UnauthorizedAccessException?"sign in to Codex with ChatGPT":"check Codex access, CLI version and local storage";
                Status($"Unavailable · {problem} · next check {nextAgent.ToLocalTime():MMM d HH:mm}");
            }
        } finally {
            if(!token.IsCancellationRequested){reviewing=false;Render();}
        }
    }
}
