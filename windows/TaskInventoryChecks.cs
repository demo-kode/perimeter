using System;
using System.Linq;

namespace Perimeter;

internal static class TaskInventoryChecks
{
    internal static void Run()
    {
        static void Check(bool ok,string test)
        {
            if(!ok)throw new InvalidOperationException("Task inventory "+test);
        }
        static bool Hash(string value)=>value.Length==64 && value.All(Uri.IsHexDigit);
        const string path=@"\Microsoft\Windows\Example\LocalName";
        const string xml="<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'>"+
            "<RegistrationInfo><Date>2025-01-01T00:00:00</Date></RegistrationInfo>"+
            "<Triggers><TimeTrigger><StartBoundary>2025-02-01T00:00:00</StartBoundary></TimeTrigger></Triggers>"+
            "<Actions><Exec><Command>private.exe</Command></Exec></Actions></Task>";
        var initial=WindowsSettings.TaskEntry(path,xml);
        var renewed=WindowsSettings.TaskEntry(path.ToLowerInvariant(),xml.Replace("2025-01","2026-01"));
        var edited=WindowsSettings.TaskEntry(path,xml.Replace("private.exe","changed.exe"));
        var moved=WindowsSettings.TaskEntry(@"\Microsoft\WindowsExtra\Example\LocalName",xml);
        Check(Hash(initial.Id) && Hash(initial.Item.Digest) && initial.Item.Raw==null,"digest privacy");
        Check(initial.Id==renewed.Id && initial.Item.Digest==renewed.Item.Digest,"registration stability");
        Check(initial.Id==edited.Id && initial.Item.Digest!=edited.Item.Digest,"action edit");
        Check(initial.Item.ActionDigest!=null && initial.Item.ActionDigest!=edited.Item.ActionDigest &&
            initial.Item.ActionDigest==WindowsSettings.TaskEntry(path,xml.Replace("2025-02","2026-02")).Item.ActionDigest,
            "separate action and trigger edits");
        Check(initial.Item.Digest!=WindowsSettings.TaskEntry(path,xml.Replace("2025-02","2026-02")).Item.Digest,"trigger edit");
        Check(initial.Id!=moved.Id && initial.Item.Digest==moved.Item.Digest,"path identity");
        Check(initial.Item.TaskClass=="windows_folder" && renewed.Item.TaskClass=="windows_folder" &&
            moved.Item.TaskClass=="other_folder" &&
            WindowsSettings.TaskEntry(@"\Microsoft\Windows",xml).Item.TaskClass=="other_folder" &&
            WindowsSettings.TaskEntry("LocalName",xml).Item.TaskClass=="unknown","folder boundary");
        var local=WindowsSettings.TaskEntry("\\Local\nName\u202e",xml).Item;
        Check(local.Label=="LocalName" && local.TaskClass=="other_folder","local display");
    }
}
