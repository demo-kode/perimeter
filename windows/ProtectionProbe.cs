using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Perimeter;

internal static class ProtectionProbe
{
    // Only exit codes cross the process boundary. Reserve ordinary shell failures for unknown.
    const string Command = """
        $ErrorActionPreference = 'Stop'
        $WarningPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        try {
            Import-Module -Name ($PSHOME + '\Modules\Defender\Defender.psd1') -ErrorAction Stop
            $rows = @(Defender\Get-MpComputerStatus -ErrorAction Stop)
            if ($rows.Count -ne 1) { exit 22 }
            $s = $rows[0]
            $mode = $s.AMRunningMode
            $service = $s.AMServiceEnabled
            $av = $s.AntivirusEnabled
            $rt = $s.RealTimeProtectionEnabled
            $stale = $s.DefenderSignaturesOutOfDate

            if (($service -is [bool] -and !$service) -or
                ($av -is [bool] -and !$av) -or
                ($rt -is [bool] -and !$rt) -or
                ($stale -is [bool] -and $stale) -or
                ($mode -is [string] -and $mode -in @('Passive', 'Passive Mode', 'SxS Passive Mode', 'EDR Block Mode', 'Disabled'))) {
                exit 21
            }
            if ($mode -is [string] -and $mode -eq 'Normal' -and
                $service -is [bool] -and $service -and
                $av -is [bool] -and $av -and
                $rt -is [bool] -and $rt -and
                $stale -is [bool] -and !$stale) {
                exit 20
            }
        } catch { exit 22 }
        exit 22
        """;

    internal static async Task<bool?> ReadAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(9));
        using var process = new Process();
        bool started = false;
        try
        {
            var system = Environment.SystemDirectory;
            if (!Path.IsPathFullyQualified(system)) return null;
            var shell = Path.Combine(system, @"WindowsPowerShell\v1.0");
            var info = new ProcessStartInfo(Path.Combine(shell, "powershell.exe"))
            {
                WorkingDirectory = system,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                ArgumentList = { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", Command }
            };
            info.Environment["PSModulePath"] = Path.Combine(shell, "Modules");
            process.StartInfo = info;
            started = process.Start();
            if (!started) return null;
            process.StandardInput.Close();
            await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);

            // Reject any diagnostic or unexpected output without collecting its contents.
            var buffer = new byte[1];
            if (await process.StandardOutput.BaseStream.ReadAsync(buffer, deadline.Token).ConfigureAwait(false) != 0 ||
                await process.StandardError.BaseStream.ReadAsync(buffer, deadline.Token).ConfigureAwait(false) != 0)
                return null;

            deadline.Token.ThrowIfCancellationRequested();
            return process.ExitCode switch { 20 => true, 21 => false, _ => null };
        }
        catch (Exception)
        {
            token.ThrowIfCancellationRequested();
            return null;
        }
        finally
        {
            if (started)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (Exception) { /* Best effort if the process exited concurrently or access was lost. */ }
            }
        }
    }
}
