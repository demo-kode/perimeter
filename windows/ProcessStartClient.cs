#nullable enable

using System;
using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace Perimeter;

// A settings change can recreate the sensor. Only an explicit launch can
// permit one service connection, even across sensor restarts.
internal sealed class ProcessStartOptIn(string[] args)
{
    private int available = Array.IndexOf(args, "--live-process-starts") >= 0 ? 1 : 0;
    internal bool Take() => Interlocked.Exchange(ref available, 0) == 1;
}

internal static class ProcessStartClient
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static async Task ReceiveAsync(Action ready, Action<int, string> launch, CancellationToken stop)
    {
        using var pipe = new NamedPipeClientStream(".", "Perimeter.ProcessStarts.v1",
            PipeDirection.In, PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
        await pipe.ConnectAsync(1000, stop).ConfigureAwait(false);
        VerifyServer(pipe.SafePipeHandle);
        await ReadFramesAsync(pipe, ready, launch, stop).ConfigureAwait(false);
    }

    internal static async Task ReadFramesAsync(Stream input, Action ready, Action<int, string> launch,
        CancellationToken stop)
    {
        byte[] header = new byte[8];
        byte[] payload = new byte[1024];
        bool started = false;
        while (true)
        {
            int pid, length;
            // Share one deadline across the header and body, including partial reads.
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(15));
                await input.ReadExactlyAsync(header, deadline.Token).ConfigureAwait(false);
                pid = BinaryPrimitives.ReadInt32LittleEndian(header);
                length = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4));
                if (pid != 0 || length != 0)
                {
                    if (!started || pid <= 0 || length < 1 || length > payload.Length)
                        throw new InvalidDataException("Invalid process-start frame header.");

                    await input.ReadExactlyAsync(payload.AsMemory(0, length), deadline.Token)
                        .ConfigureAwait(false);
                }
                deadline.Token.ThrowIfCancellationRequested();
            }

            if (!started)
            {
                started = true;
                ready();
            }
            else if (pid != 0)
            {
                string name = StrictUtf8.GetString(payload, 0, length);
                if (name.Length is 0 or > 260 || name is "." or "..")
                    throw new InvalidDataException("Invalid executable name.");

                foreach (char c in name)
                {
                    if (c is '/' or '\\' or ':' || char.IsControl(c))
                        throw new InvalidDataException("Invalid character in executable name.");
                }
                launch(pid, name);
            }
        }
    }

    internal static void VerifyServer(SafePipeHandle pipe)
    {
        const uint ScManagerConnect = 0x0001;
        const uint ServiceQueryStatus = 0x0004;
        const uint ServiceWin32OwnProcess = 0x0010;
        const uint ServiceRunning = 4;
        const int ScStatusProcessInfo = 0;

        if (!GetNamedPipeServerProcessId(pipe, out uint serverPid))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        using var manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager.IsInvalid)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        using var service = OpenServiceW(manager, "PerimeterProcessStarts", ServiceQueryStatus);
        if (service.IsInvalid)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        if (!QueryServiceStatusEx(service, ScStatusProcessInfo, out ServiceStatusProcess status,
                (uint)Marshal.SizeOf<ServiceStatusProcess>(), out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        if (status.ServiceType != ServiceWin32OwnProcess || status.CurrentState != ServiceRunning ||
            serverPid == 0 || status.ProcessId != serverPid)
            throw new UnauthorizedAccessException("Process-start pipe server failed verification.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenSCManagerW(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service, int level,
        out ServiceStatusProcess status, uint size, out uint needed);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
