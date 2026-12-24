// Built into the test executable only. No SCM registration, elevation or WMI required.
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace PerimeterService
{
    static class ServiceChecks
    {
        static void Check(bool value, string test)
        {
            if (!value) throw new Exception(test);
        }

        public static void Main()
        {
            var sid = WindowsIdentity.GetCurrent().User;
            var acl = ProcessStarts.Permissions(sid);
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();
            Check(acl.AreAccessRulesProtected && rules.Count == 3, "restricted DACL");
            Check(rules.Any(r => r.IdentityReference.Equals(sid) && r.AccessControlType == AccessControlType.Allow &&
                r.PipeAccessRights == (PipeAccessRights.Read | PipeAccessRights.Synchronize)), "read-only user");
            Check(rules.Any(r => ((SecurityIdentifier)r.IdentityReference).IsWellKnown(WellKnownSidType.NetworkSid) &&
                r.AccessControlType == AccessControlType.Deny), "network denied");
            foreach (var bad in new[] { "", "C:\\secret.exe", "x/y", "..", "bad\nname", new string('x', 261) })
            {
                try { ProcessStarts.Frame(42, bad); throw new Exception("unsafe name"); }
                catch (InvalidDataException) { }
            }
            string name = "Perimeter.Test." + Guid.NewGuid().ToString("N");
            using (var service = new ProcessStarts(sid))
            using (var pipe = service.OpenPipe(name))
            using (var client = new NamedPipeClientStream(".", name, PipeDirection.In,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous))
            {
                var pending = pipe.WaitForConnectionAsync();
                client.Connect(2000);
                Check(pending.Wait(2000), "local connection timeout");
                Check(!client.CanWrite && !pipe.CanRead, "one way");
                Check(ProcessStarts.ClientSession(pipe) == Process.GetCurrentProcess().SessionId, "client session");
                service.Send(pipe, new byte[8]);
                service.Send(pipe, ProcessStarts.Frame(42, "app.exe"));
                byte[] expected = {0,0,0,0,0,0,0,0,42,0,0,0,7,0,0,0,97,112,112,46,101,120,101};
                using (var reader = new BinaryReader(client, System.Text.Encoding.UTF8, true))
                    Check(reader.ReadBytes(expected.Length).SequenceEqual(expected), "wire format");
                // No more client reads. The pipe must cut off the outstanding write.
                bool bounded = false;
                byte[] full = ProcessStarts.Frame(42, new string('x', 255));
                try
                {
                    for (int i = 0; i < 256; i++) service.Send(pipe, full);
                }
                catch (System.TimeoutException) { bounded = true; }
                Check(bounded, "stalled reader timeout");
            }
            Console.WriteLine("PASS service ACL, session ID, one-way local pipe, name validation, framing and stalled reader timeout");
        }
    }
}
