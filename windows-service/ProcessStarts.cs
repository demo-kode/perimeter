// Built with the Windows .NET Framework compiler. Nothing from the GUI is loaded here.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace PerimeterService
{
    internal sealed class ProcessStarts : ServiceBase
    {
        internal const string PipeName = "Perimeter.ProcessStarts.v1";
        static readonly byte[] Ready = new byte[8];
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        readonly SecurityIdentifier reader;
        readonly CancellationTokenSource stop = new CancellationTokenSource();
        Thread worker;
        int logoffGeneration;

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeClientSessionId(SafePipeHandle handle, out uint session);

        public static int Main(string[] args)
        {
            if (args.Length != 1 || Environment.UserInteractive) return 2;
            var user = new SecurityIdentifier(args[0]);
            if (!user.IsAccountSid() || user.Value != args[0]) return 2;
            ServiceBase.Run(new ProcessStarts(user));
            return 0;
        }

        internal ProcessStarts(SecurityIdentifier user)
        {
            reader = user;
            ServiceName = "PerimeterProcessStarts";
            AutoLog = false;
            CanHandleSessionChangeEvent = true;
            CanShutdown = true;
        }

        protected override void OnStart(string[] args)
        {
            worker = new Thread(Serve) { IsBackground = true };
            worker.Start();
        }

        protected override void OnStop()
        {
            stop.Cancel();
            worker.Join(4000);
        }

        protected override void OnShutdown() { OnStop(); }

        protected override void OnSessionChange(SessionChangeDescription change)
        {
            if (change.Reason == SessionChangeReason.SessionLogoff)
                Interlocked.Increment(ref logoffGeneration);
        }

        internal static PipeSecurity Permissions(SecurityIdentifier user)
        {
            var acl = new PipeSecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.Read | PipeAccessRights.Synchronize,
                AccessControlType.Allow));
            return acl;
        }

        internal NamedPipeServerStream OpenPipe(string name)
        {
            return new NamedPipeServerStream(name, PipeDirection.Out, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 0, 4096, Permissions(reader));
        }

        internal static uint ClientSession(NamedPipeServerStream pipe)
        {
            uint session;
            if (!GetNamedPipeClientSessionId(pipe.SafePipeHandle, out session) ||
                session == 0 || session > Int32.MaxValue)
                throw new UnauthorizedAccessException();
            return session;
        }

        void Serve()
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using (var pipe = OpenPipe(PipeName))
                    {
                        pipe.WaitForConnectionAsync(stop.Token).Wait(stop.Token);
                        int generation = Volatile.Read(ref logoffGeneration);
                        Subscribe(pipe, ClientSession(pipe), generation);
                    }
                }
                // Lost connection, unavailable WMI or a busy pipe. Never log process data.
                catch (Exception) { stop.Token.WaitHandle.WaitOne(2000); }
            }
        }

        internal static byte[] Frame(int pid, string name)
        {
            if (pid <= 0 || String.IsNullOrEmpty(name) || name.Length > 260 || name == "." || name == "..")
                throw new InvalidDataException();
            foreach (char c in name)
                if (c == '/' || c == '\\' || c == ':' || Char.IsControl(c))
                    throw new InvalidDataException();
            byte[] payload = Utf8.GetBytes(name);
            using (var buffer = new MemoryStream())
            using (var writer = new BinaryWriter(buffer))
            {
                writer.Write(pid);
                writer.Write(payload.Length);
                writer.Write(payload);
                return buffer.ToArray();
            }
        }

        // Only one in-flight frame. A reader that stops draining loses the subscription.
        internal void Send(NamedPipeServerStream pipe, byte[] frame)
        {
            var write = pipe.WriteAsync(frame, 0, frame.Length, stop.Token);
            if (!write.Wait(2000, stop.Token)) throw new System.TimeoutException();
        }

        static void Release(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj)) Marshal.FinalReleaseComObject(obj);
        }

        void Subscribe(NamedPipeServerStream pipe, uint session, int generation)
        {
            object locator = null, service = null, subscription = null;
            try
            {
                locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator", true));
                service = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
                subscription = ((dynamic)service).ExecNotificationQuery(
                    "SELECT * FROM Win32_ProcessStartTrace WHERE SessionID=" +
                    session.ToString(CultureInfo.InvariantCulture));
                Send(pipe, Ready);
                var heartbeat = Stopwatch.StartNew();
                while (!stop.IsCancellationRequested && generation == Volatile.Read(ref logoffGeneration))
                {
                    object entry = null;
                    try
                    {
                        try { entry = ((dynamic)subscription).NextEvent(1000); }
                        catch (COMException e) { if ((uint)e.ErrorCode != 0x80043001) throw; }
                        if (entry != null && generation == Volatile.Read(ref logoffGeneration) &&
                            (uint)((dynamic)entry).SessionID == session)
                        {
                            int pid = (int)((dynamic)entry).ProcessID;
                            string name = (string)((dynamic)entry).ProcessName;
                            if (pid > 0) Send(pipe, Frame(pid, name));
                        }
                    }
                    finally { Release(entry); }
                    if (heartbeat.ElapsedMilliseconds >= 5000)
                    {
                        Send(pipe, Ready);
                        heartbeat.Restart();
                    }
                }
            }
            finally { Release(subscription); Release(service); Release(locator); }
        }
    }
}
