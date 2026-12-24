#nullable enable

using System;
using System.IO;
using System.IO.Pipelines;
using System.Threading;
using System.Threading.Tasks;

namespace Perimeter;

internal static class MemoryDuplex
{
    internal static (Stream Client, Stream Server) Create()
    {
        var toClient = new Pipe();
        var toServer = new Pipe();
        return (new Endpoint(toClient.Reader.AsStream(), toServer.Writer.AsStream()),
                new Endpoint(toServer.Reader.AsStream(), toClient.Writer.AsStream()));
    }

    private sealed class Endpoint(Stream input, Stream output) : Stream
    {
        private int disposed;

        public override bool CanRead => Volatile.Read(ref disposed) == 0;
        public override bool CanWrite => Volatile.Read(ref disposed) == 0;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            input.Read(buffer, offset, count);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            input.ReadAsync(buffer, offset, count, cancellationToken);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            input.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) =>
            output.Write(buffer, offset, count);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            output.WriteAsync(buffer, offset, count, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            output.WriteAsync(buffer, cancellationToken);

        public override void Flush() => output.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) =>
            output.FlushAsync(cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref disposed, 1) == 0)
            {
                try
                {
                    // Completing this writer lets the peer drain buffered data and see EOF.
                    output.Dispose();
                }
                finally
                {
                    input.Dispose();
                }
            }
            base.Dispose(disposing);
        }
    }
}
