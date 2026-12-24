using System;
using System.Runtime.InteropServices;

namespace Perimeter;

// Session-only corroboration of a *reviewed* report. It never changes the
// recorded verdict, a user's decision, or the facts sent to the reviewer.
sealed record HealthCheck(DateTimeOffset At,bool? Protected,int? CommitPercent,DateTimeOffset Boot)
{
    internal static bool ProtectionReport(Finding f)=>!f.High && f.DefenderReport=="ON";
    internal static bool MemoryReport(Finding f)=>f.Health && f.Title=="Low virtual memory" &&
        f.Timeline.Count>0 && f.Timeline[0].Log is {Channel:"System",Number:2004};

    internal bool Fresh(DateTimeOffset now)=>now>=At && now-At<ReviewBudget.Interval;

    internal bool Recovered(Finding f,DateTimeOffset now)
    {
        if(!Fresh(now) || f.Remote || f.PatchKey!=null || f.At>now || f.LastSeen>now)return false;
        // A repeated failure to publish the same ON state can use the same
        // fresh Defender reading, even if it arrived after the check.
        if(ProtectionReport(f))return Protected==true;
        // Only retire pressure from a prior boot. A quiet sample taken while
        // the same workload may still be running cannot establish recovery.
        return MemoryReport(f) && f.At<Boot.AddMinutes(-1) && (f.LastSeen??f.At)<Boot.AddMinutes(-1)
            && CommitPercent is >=0 and <75;
    }

    internal string Describe(Finding f)
    {
        string? text=ProtectionReport(f)?Protected switch {
            true=>"Defender reported normal mode, active real-time protection and current signatures. Security Center reporting may still be failing.",
            false=>"Defender reported a protection or signature issue. Check Windows Security for details.",
            null=>"Defender status could not be verified."
        }:MemoryReport(f)?CommitPercent is int percent?
            $"Windows was using {percent}% of its system commit limit."+(f.Quiet?" This event predates the current boot.":""):
            "Current memory pressure could not be verified.":null;
        return text==null?"":$"Local check · {At.ToLocalTime():MMM d, HH:mm}   {text}";
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PerformanceInfo
    {
        public uint Size;
        public nuint CommitTotal,CommitLimit,CommitPeak,PhysicalTotal,PhysicalAvailable,SystemCache,
            KernelTotal,KernelPaged,KernelNonpaged,PageSize;
        public uint HandleCount,ProcessCount,ThreadCount;
    }

    [DllImport("psapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool GetPerformanceInfo(out PerformanceInfo info,uint size);

    internal static int? ReadCommit()
    {
        try {
            if(!GetPerformanceInfo(out var data,(uint)Marshal.SizeOf<PerformanceInfo>()) ||
                data.CommitTotal==0 || data.CommitLimit<data.CommitTotal)return null;
            return (int)Math.Ceiling(100.0*(double)data.CommitTotal/(double)data.CommitLimit);
        } catch(Exception e) when(e is DllNotFoundException or EntryPointNotFoundException){
            return null;
        }
    }
}
