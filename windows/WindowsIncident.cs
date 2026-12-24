using System;
using System.Collections.Generic;
using System.Linq;

namespace Perimeter;

// A local view. The journal keeps every source row and its own review.
sealed class WindowsIncident(Finding[] members)
{
    public Finding[] Members { get; }=members;
    internal Finding Latest=>Members[0];
    internal int Events=>Members.Sum(f=>f.Count);

    static string Key(Finding f)
    {
        if(!f.Health || f.Closed || f.PatchKey!=null || f.Remote)return f.Id.ToString();
        if(f.Decision.Length!=0)return (f.DecisionBatch??f.Id).ToString();
        var first=f.Timeline.FirstOrDefault();
        var identity=first?.Identity;
        string? subject=f.DefenderReport is string state?"SecurityCenter/"+state:
            f.Title=="Low virtual memory" && identity?.ProcessInstance is {Length:>0} instance?"memory/"+instance:
            f.Title=="Service failure" && first?.Log is {Channel:"System"} log &&
                identity is {Provider:"Service Control Manager",Summary:{Length:>0}}?
                "service/"+log.Number+"/"+identity.Summary:null;
        return subject==null?f.Id.ToString():$"{f.High}/{f.Label}/{subject}";
    }

    internal static WindowsIncident[] Group(IEnumerable<Finding> items)=>items
        .OrderByDescending(f=>f.At).GroupBy(Key).Select(g=>new WindowsIncident(g.ToArray())).ToArray();

    internal void Decide(string state)
    {
        Guid? batch=state.Length>0 && Members.Length>1?Guid.NewGuid():null;
        foreach(var f in Members){
            f.Decision=state;
            f.DecisionBatch=batch;
        }
    }

    // Only the number of repetitions and retained samples may differ.
    // Additional products, status transitions or severity changes need a fresh review.
    internal static bool SameReport(ReviewFacts a,ReviewFacts b)=>
        a.Category=="protection_reporting" && a.Operation!=null &&
        a.Occurrences>=3 && b.Occurrences>=3 &&
        (a with {Occurrences=b.Occurrences,Evidence=b.Evidence})==b;

    internal static bool ReuseWarnings(EndpointHistory history,DateTimeOffset now)
    {
        Finding? source=null;
        bool changed=false;
        foreach(var f in history.Items.Where(f=>f.DefenderReport!=null).OrderBy(f=>f.At)){
            if(!f.Open || f.High!=source?.High || f.DefenderReport!=source?.DefenderReport)source=null;
            if(f.Open && !f.SharedReview && (f.Verdict is "inspect" or "urgent")){
                source=f;
                continue;
            }
            if(!f.Open || f.SharedReview)continue;
            if(!f.Pending){source=null;continue;}
            if(source==null || source.Reference?.StartsWith("https://",StringComparison.OrdinalIgnoreCase)!=true || source.LastAttempt>now ||
                now-source.LastAttempt>=TimeSpan.FromHours(24) || f.At-source.At>TimeSpan.FromHours(24))continue;
            var original=ReviewFacts.From(source);
            var current=ReviewFacts.From(f);
            if(source.ReviewVersion!=original.Version() || !SameReport(original,current))continue;
            f.Review=source.Review;
            f.ReviewVersion=current.Version();
            f.Reason=source.Reason;
            f.Reference=source.Reference;
            f.SharedReview=true;
            f.Check=source.Check;
            f.Warned=true;
            f.WarnedUrgent=source.Urgent;
            changed=true;
        }
        return changed;
    }
}
