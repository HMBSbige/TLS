using System.Buffers;
using System.Globalization;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tls.Benchmarks;

/// <summary>
/// Aggregates transport reads, input advances, output buffer requests, advances, flushes, bytes and TLS records across server connections.
/// </summary>
internal static class TransportCounters
{
	private static long _reads;
	private static long _readsPending;
	private static long _readsNothingNew;
	private static long _readBytes;
	private static long _advances;
	private static long _advancesExaminedShort;
	private static long _advancesLeaving;
	private static long _getMemory;
	private static long _outputAdvances;
	private static long _flushes;
	private static long _flushesPending;
	private static long _flushedBytes;
	private static long _flushedRecords;
	private static long _flushesOfSeveralRecords;
	private static long _emptyFlushes;

	/// <summary>Serializes server counters in <see cref="Names" /> order.</summary>
	public static string Snapshot()
	{
		long[] counts = [R(ref _reads), R(ref _readsPending), R(ref _readsNothingNew), R(ref _readBytes), R(ref _advances), R(ref _advancesExaminedShort), R(ref _advancesLeaving), R(ref _getMemory), R(ref _outputAdvances), R(ref _flushes), R(ref _flushesPending), R(ref _flushedBytes), R(ref _flushedRecords), R(ref _flushesOfSeveralRecords), R(ref _emptyFlushes)];
		return string.Join(' ', Names.Zip(counts, static (name, count) => string.Create(CultureInfo.InvariantCulture, $"{name}={count}")));

		static long R(ref long value)
		{
			return Interlocked.Read(ref value);
		}
	}

	public static readonly string[] Names = ["reads", "readsPending", "readsNothingNew", "readBytes", "advances", "advancesExaminedShort", "advancesLeaving", "getMemory", "outputAdvances", "flushes", "flushesPending", "flushedBytes", "flushedRecords", "flushesOfSeveralRecords", "emptyFlushes"];

	/// <summary>Installs counters below the TLS middleware so they observe ciphertext.</summary>
	public static Func<Microsoft.AspNetCore.Connections.ConnectionDelegate, Microsoft.AspNetCore.Connections.ConnectionDelegate> Middleware { get; } = next => async context =>
	{
		IDuplexPipe transport = context.Transport;
		context.Transport = new CountingDuplexPipe(transport);
		try
		{
			await next(context);
		}
		finally
		{
			context.Transport = transport;
		}
	};

	private sealed class CountingDuplexPipe(IDuplexPipe inner) : IDuplexPipe
	{
		public PipeReader Input { get; } = new CountingReader(inner.Input);

		public PipeWriter Output { get; } = new CountingWriter(inner.Output);
	}

	private sealed class CountingReader(PipeReader inner) : PipeReader
	{
		private ReadOnlySequence<byte> _last;

		/// <summary>Unconsumed bytes left after the last AdvanceTo, which a read with nothing new returns again.</summary>
		private long _left;

		public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
		{
			Interlocked.Increment(ref _reads);
			ValueTask<ReadResult> read = inner.ReadAsync(cancellationToken);
			if (read.IsCompletedSuccessfully)
			{
				return ValueTask.FromResult(Note(read.Result));
			}

			Interlocked.Increment(ref _readsPending);
			return Await(read);
		}

		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		private async ValueTask<ReadResult> Await(ValueTask<ReadResult> read)
		{
			return Note(await read.ConfigureAwait(false));
		}

		private ReadResult Note(ReadResult result)
		{
			_last = result.Buffer;
			if (result.Buffer.Length <= _left && !result.IsCompleted && !result.IsCanceled)
			{
				Interlocked.Increment(ref _readsNothingNew);
			}

			Interlocked.Add(ref _readBytes, Math.Max(0, result.Buffer.Length - _left));
			return result;
		}

		public override bool TryRead(out ReadResult result)
		{
			Interlocked.Increment(ref _reads);
			if (inner.TryRead(out result))
			{
				Note(result);
				return true;
			}

			return false;
		}

		public override void AdvanceTo(SequencePosition consumed)
		{
			AdvanceTo(consumed, consumed);
		}

		public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
		{
			Interlocked.Increment(ref _advances);
			_left = _last.Slice(consumed).Length;
			if (_left is not 0)
			{
				Interlocked.Increment(ref _advancesLeaving);
				if (!examined.Equals(_last.End))
				{
					// Unexamined bytes let the next read complete without waiting for new data.
					Interlocked.Increment(ref _advancesExaminedShort);
				}
			}

			_last = default;
			inner.AdvanceTo(consumed, examined);
		}

		public override void CancelPendingRead()
		{
			inner.CancelPendingRead();
		}

		public override void Complete(Exception? exception = null)
		{
			inner.Complete(exception);
		}

		public override ValueTask CompleteAsync(Exception? exception = null)
		{
			return inner.CompleteAsync(exception);
		}
	}

	private sealed class CountingWriter(PipeWriter inner) : PipeWriter
	{
		private Memory<byte> _lent;
		private long _bytes;
		private long _records;

		/// <summary>Payload bytes outstanding after a complete header, or zero while reading a header or between records.</summary>
		private int _recordLeft;

		private readonly byte[] _header = new byte[5];
		private int _headerSeen;

		public override bool CanGetUnflushedBytes => inner.CanGetUnflushedBytes;

		public override long UnflushedBytes => inner.UnflushedBytes;

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			Interlocked.Increment(ref _getMemory);
			return _lent = inner.GetMemory(sizeHint);
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			return GetMemory(sizeHint).Span;
		}

		public override void Advance(int bytes)
		{
			Interlocked.Increment(ref _outputAdvances);
			ReadOnlySpan<byte> data = _lent.Span.Slice(0, bytes);
			_lent = default;
			_bytes += bytes;
			// A record counts when its full header is available, even if the header spans advances.
			while (!data.IsEmpty)
			{
				if (_recordLeft > 0)
				{
					int skip = Math.Min(_recordLeft, data.Length);
					_recordLeft -= skip;
					data = data.Slice(skip);
					continue;
				}

				int take = Math.Min(5 - _headerSeen, data.Length);
				data.Slice(0, take).CopyTo(_header.AsSpan(_headerSeen));
				_headerSeen += take;
				data = data.Slice(take);
				if (_headerSeen is 5)
				{
					_headerSeen = 0;
					_recordLeft = _header[3] << 8 | _header[4];
					++_records;
				}
			}

			inner.Advance(bytes);
		}

		public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			Interlocked.Increment(ref _flushes);
			Interlocked.Add(ref _flushedBytes, _bytes);
			Interlocked.Add(ref _flushedRecords, _records);
			if (_records > 1)
			{
				Interlocked.Increment(ref _flushesOfSeveralRecords);
			}

			if (_bytes is 0)
			{
				Interlocked.Increment(ref _emptyFlushes);
			}

			_bytes = 0;
			_records = 0;
			ValueTask<FlushResult> flush = inner.FlushAsync(cancellationToken);
			if (!flush.IsCompleted)
			{
				Interlocked.Increment(ref _flushesPending);
			}

			return flush;
		}

		public override void CancelPendingFlush()
		{
			inner.CancelPendingFlush();
		}

		public override void Complete(Exception? exception = null)
		{
			inner.Complete(exception);
		}

		public override ValueTask CompleteAsync(Exception? exception = null)
		{
			return inner.CompleteAsync(exception);
		}
	}
}

/// <summary>Counts client stream reads and writes across connections, each a receive or a send of the socket.</summary>
internal sealed class CountingStream(Stream inner) : ConnectionStream
{
	private static long _reads;
	private static long _writes;

	public static long Reads => Interlocked.Read(ref _reads);

	public static long Writes => Interlocked.Read(ref _writes);

	public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Interlocked.Increment(ref _reads);
		return inner.ReadAsync(buffer, cancellationToken);
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		Interlocked.Increment(ref _reads);
		return inner.Read(buffer, offset, count);
	}

	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Interlocked.Increment(ref _writes);
		return inner.WriteAsync(buffer, cancellationToken);
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		Interlocked.Increment(ref _writes);
		inner.Write(buffer, offset, count);
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return inner.FlushAsync(cancellationToken);
	}

	public override void Flush()
	{
		inner.Flush();
	}

	protected override void Dispose(bool disposing)
	{
		if (disposing)
		{
			inner.Dispose();
		}

		base.Dispose(disposing);
	}

	public override ValueTask DisposeAsync()
	{
		return inner.DisposeAsync();
	}
}

/// <summary>
/// Reads Windows process I/O counts, context switches of live threads, and aggregate busy CPU time.
/// Unavailable counters return NaN, which propagates through differences.
/// </summary>
internal static partial class KernelCounters
{
	/// <summary>The reads, writes and other I/O operations of this process so far; Windows counts socket operations as other, except those that complete at once.</summary>
	/// <remarks>The process pseudo-handle avoids a managed allocation between allocation samples.</remarks>
	public static (double Reads, double Writes, double Other) IoOperations()
	{
		return OperatingSystem.IsWindows() && GetProcessIoCounters(GetCurrentProcess(), out IoCounters counters) ? (counters.ReadOperationCount, counters.WriteOperationCount, counters.OtherOperationCount) : (double.NaN, double.NaN, double.NaN);
	}

	/// <summary>Sums context switches for this process's live threads, returning NaN if unavailable.</summary>
	/// <remarks>Native storage keeps the query buffer out of managed allocation and collection counts.</remarks>
	public static unsafe double ContextSwitches()
	{
		if (!OperatingSystem.IsWindows())
		{
			return double.NaN;
		}

		int length = 1 << 20;
		while (true)
		{
			byte* start = (byte*)NativeMemory.Alloc((nuint)length);
			try
			{
				// SystemProcessInformation
				int status = NtQuerySystemInformation(5, start, length, out int needed);
				if (status is unchecked((int)0xC0000004))
				{
					length = Math.Max(length * 2, needed + (1 << 16));
					continue;
				}

				return status is 0 ? ContextSwitches(start) : double.NaN;
			}
			finally
			{
				NativeMemory.Free(start);
			}
		}
	}

	/// <summary>Returns cumulative busy CPU time in nanoseconds, limited to the calling thread's primary processor group on systems with more than 64 processors, or NaN if unavailable.</summary>
	public static double MachineBusyNanoseconds()
	{
		// The kernel time that GetSystemTimes reports includes the idle time.
		return OperatingSystem.IsWindows() && GetSystemTimes(out long idle, out long kernel, out long user) ? TimeSpan.FromTicks(kernel + user - idle).TotalNanoseconds : double.NaN;
	}

	private static unsafe double ContextSwitches(byte* entry)
	{
		int id = Environment.ProcessId;
		while (true)
		{
			// In the x64 SYSTEM_PROCESS_INFORMATION layout, NextEntryOffset is at 0, NumberOfThreads at 4 and UniqueProcessId at 0x50.
			// The thread array starts at 0x100 with stride 0x50 and ContextSwitches at offset 0x40.
			uint next = *(uint*)entry;
			if ((long)*(nint*)(entry + 0x50) == id)
			{
				uint threads = *(uint*)(entry + 4);
				long switches = 0;
				for (int index = 0; index < threads; index++)
				{
					switches += *(uint*)(entry + 0x100 + (index * 0x50) + 0x40);
				}

				return switches;
			}

			if (next is 0)
			{
				return double.NaN;
			}

			entry += next;
		}
	}

	[LibraryImport("kernel32.dll")]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static partial bool GetSystemTimes(out long idle, out long kernel, out long user);

	[LibraryImport("kernel32.dll")]
	private static partial nint GetCurrentProcess();

	[LibraryImport("kernel32.dll")]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static partial bool GetProcessIoCounters(nint process, out IoCounters counters);

	[LibraryImport("ntdll.dll")]
	private static unsafe partial int NtQuerySystemInformation(int informationClass, void* information, int length, out int returned);

	[StructLayout(LayoutKind.Sequential)]
	private struct IoCounters
	{
		public ulong ReadOperationCount;
		public ulong WriteOperationCount;
		public ulong OtherOperationCount;
		public ulong ReadTransferCount;
		public ulong WriteTransferCount;
		public ulong OtherTransferCount;
	}
}
