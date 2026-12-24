using System;
using System.Linq;
using System.Text.Json;

namespace Perimeter;

internal static class IncidentChecks
{
    internal static void Run()
    {
        static void Check(bool ok,string test)
        {
            if(!ok)throw new InvalidOperationException("Incident "+test);
        }

        static Finding Reviewed(Finding item,bool legacy=false)
        {
            item.Review="inspect";
            item.ReviewVersion=ReviewFacts.From(item,enrich:!legacy).Version();
            return item;
        }

        static Finding Stored(int hour,string? report,bool high=false)
        {
            var at=DateTimeOffset.UnixEpoch.AddHours(hour);
            var item=new Finding{Title="Application error 16",Health=true,High=high,At=at,Count=2,
                Timeline=[new(at,"Status",new("Application",hour,16,at)){SecurityReport=report}]};
            var json=JsonSerializer.Serialize(Reviewed(item,legacy:true));
            var saved=JsonSerializer.Deserialize<Finding>(json)!;
            Check(saved.Warning && saved.Timeline.Single().Identity==null,"stored warning without identity");
            return saved;
        }

        static void Expect(Finding[] input,params Finding[][] expected)
        {
            var before=JsonSerializer.Serialize(input);
            var incidents=WindowsIncident.Group(input);
            Check(incidents.Length==expected.Length,"group count");
            foreach(var members in expected)
                Check(incidents.Count(i=>i.Members.SequenceEqual(members))==1,
                    "membership and newest first for "+members[0].Title+" at "+members[0].At);
            Check(JsonSerializer.Serialize(input)==before,"original order, counts, evidence and reviews");
            Check(!before.Contains("private-") && !JsonSerializer.Serialize(incidents).Contains("private-") &&
                !JsonSerializer.Serialize(input.Select(f=>ReviewFacts.From(f))).Contains("private-"),
                "local details excluded");
        }

        const string on="defender_report_on_failed",off="defender_report_off_failed";
        var first=Stored(1,on);
        var last=Stored(72,on);
        var middle=Stored(20,on);
        var disabled=Stored(2,off);
        var laterOff=Stored(30,off);
        var high=Stored(3,on,true);
        var manual=Stored(4,on);
        manual.Decision="Expected";
        var unknown=Stored(5,null);
        var other=Stored(6,null);
        var pending=Stored(7,on);
        pending.Review=null;
        Check(first.DefenderReport=="ON" && disabled.DefenderReport=="OFF","legacy reports");
        Expect([first,disabled,manual,last,high,unknown,laterOff,other,middle,pending],
            [last,middle,first],[laterOff,disabled],[manual],[high],[unknown],[other],[pending]);

        const string memory="Low virtual memory",instance="private-process-1";
        static Finding Memory(int hour,string? key,bool high=true,string title=memory)
        {
            var at=DateTimeOffset.UnixEpoch.AddHours(hour);
            var identity=new EventIdentity("private-name","private-description","private-provider"){ProcessInstance=key};
            return Reviewed(new(){Title=title,Health=true,High=high,At=at,
                Timeline=[new(at,"Event"){Identity=identity}],RawDetails={"private-raw"},LocalNames={"private-local"}});
        }

        var start=Memory(1,instance);
        var repeat=Memory(24,instance);
        var restarted=Memory(2,"private-process-2");
        var lower=Memory(3,instance,false);
        var missing=Memory(4,null);
        var missingAgain=Memory(5,null);
        var crash=Memory(6,instance,title:"Application crash or hang");
        var mixed=Memory(7,null);
        mixed.Timeline.Add(new(mixed.At,"Later"){Identity=start.Timeline[0].Identity});
        Reviewed(mixed);
        Expect([start,restarted,lower,missing,repeat,missingAgain,crash,mixed],
            [repeat,start],[restarted],[lower],[missing],[missingAgain],[crash],[mixed]);
        Check(start.Timeline[0].Identity?.ProcessInstance==instance && start.RawDetails.Single()=="private-raw" &&
            start.LocalNames.Single()=="private-local","local evidence preserved");

        foreach(string title in new[]{"Remote support","KB1234567","Scheduled tasks"}){
            Finding Separate(int hour)=>Reviewed(new(){Title=title,At=DateTimeOffset.UnixEpoch.AddHours(hour),
                Remote=title=="Remote support",PatchKey=title=="KB1234567"?"KB1234567":null});
            var a=Separate(1);
            var b=Separate(2);
            Expect([a,b],[a],[b]);
        }
    }
}
