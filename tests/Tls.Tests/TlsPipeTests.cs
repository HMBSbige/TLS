using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Connections;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// What <see cref="TlsPipe" /> does as a pipe, beyond what the transport tests check of it over <see cref="TestProtocol.TlsPipe" />: the reader's examined and consumed positions, TryRead, the cancellations and completions of both ends, backpressure, how flushes pack records, and the buffers it holds.
/// </summary>
[RunsTls]
// A test of what a pipe waits for fails when it hangs, rather than hold the run up.
[Timeout(60_000)]
public class TlsPipeTests : ProtocolTestBase
{
	/// <summary>How long a test waits for what should happen.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	/// <summary>How long a test waits for what should not happen before it concludes it did not.</summary>
	private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(200);

	/// <summary>
	/// Connects two pipes over <see cref="MemoryDuplexPipe" /> with <paramref name="segmentLength" />-byte segments and optional transport wrappers.
	/// </summary>
	private async Task<Connection> ConnectAsync(CancellationToken cancellationToken, int segmentLength = MemoryDuplexPipe.DefaultSegmentLength, TestProtocol protocol = TestProtocol.TlsPipe13, ArrayPool<byte>? pool = null, TimeProvider? time = null, Func<IDuplexPipe, IDuplexPipe>? clientTransport = null, Func<IDuplexPipe, IDuplexPipe>? serverTransport = null)
	{
		Connection connection = new(protocol, ClientOptions(protocol), ServerOptions(), segmentLength, pool, time, clientTransport, serverTransport);
		try
		{
			using CancellationTokenSource timeout = Within(Patience, cancellationToken);
			await Task.WhenAll(connection.Client.HandshakeAsync(timeout.Token).AsTask(), connection.Server.HandshakeAsync(timeout.Token).AsTask());
			return connection;
		}
		catch
		{
			await connection.DisposeAsync();
			throw;
		}
	}

	private static void Write(PipeWriter writer, ReadOnlySpan<byte> data)
	{
		data.CopyTo(writer.GetSpan(data.Length));
		writer.Advance(data.Length);
	}

	private static async Task WriteAsync(PipeWriter writer, ReadOnlyMemory<byte> data)
	{
		Write(writer, data.Span);
		await writer.FlushAsync();
	}

	/// <summary>Reads until <paramref name="length" /> bytes arrived, consuming them as they come.</summary>
	private static async Task<byte[]> ReadExactlyAsync(PipeReader reader, int length, CancellationToken cancellationToken)
	{
		byte[] data = new byte[length];
		int offset = 0;
		while (offset < length)
		{
			ReadResult result = await reader.ReadAsync(cancellationToken);
			int take = (int)Math.Min(result.Buffer.Length, length - offset);
			result.Buffer.Slice(0, take).CopyTo(data.AsSpan(offset));
			offset += take;
			reader.AdvanceTo(result.Buffer.GetPosition(take));
			if (result.IsCompleted && offset < length)
			{
				throw new EndOfStreamException("The data ended early.");
			}
		}

		return data;
	}

	/// <summary>Reads until the peer's close_notify ends the data, consuming it as it comes: what arrived, and what ended the reads otherwise.</summary>
	private static async Task<(byte[] Data, Exception? Error)> ReadToEndAsync(PipeReader reader, CancellationToken cancellationToken)
	{
		ArrayBufferWriter<byte> data = new();
		try
		{
			while (true)
			{
				ReadResult result = await reader.ReadAsync(cancellationToken);
				foreach (ReadOnlyMemory<byte> segment in result.Buffer)
				{
					data.Write(segment.Span);
				}

				reader.AdvanceTo(result.Buffer.End);
				if (result.IsCompleted)
				{
					return (data.WrittenSpan.ToArray(), null);
				}
			}
		}
		catch (Exception exception)
		{
			return (data.WrittenSpan.ToArray(), exception);
		}
	}

	[Test]
	[Arguments(TestProtocol.TlsPipe13, 1)]
	[Arguments(TestProtocol.TlsPipe13, 3)]
	[Arguments(TestProtocol.TlsPipe13, 1000)]
	[Arguments(TestProtocol.TlsPipe13, MemoryDuplexPipe.DefaultSegmentLength)]
	[Arguments(TestProtocol.TlsPipe12, 3)]
	[Arguments(TestProtocol.TlsPipe12, MemoryDuplexPipe.DefaultSegmentLength)]
	public async Task Data_CrossesBothWaysAtOnce_WhateverTheSegmentsOfTheTransport(TestProtocol protocol, int segmentLength, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken, segmentLength, protocol);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(60), cancellationToken);
		int length = segmentLength < 100 ? 60_000 : 400_000;
		byte[] toServer = RandomNumberGenerator.GetBytes(length);
		byte[] toClient = RandomNumberGenerator.GetBytes(length);

		// Writes of every size, flushed at random, so records of every size span the segments, their headers included.
		Task clientWrites = WriteInPiecesAsync(connection.Client.Output, toServer, seed: 1);
		Task serverWrites = WriteInPiecesAsync(connection.Server.Output, toClient, seed: 2);
		Task<byte[]> atServer = ReadExactlyAsync(connection.Server.Input, length, timeout.Token);
		Task<byte[]> atClient = ReadExactlyAsync(connection.Client.Input, length, timeout.Token);
		await Task.WhenAll(clientWrites, serverWrites, atServer, atClient).WaitAsync(timeout.Token);

		await Assert.That((await atServer).AsSpan().SequenceEqual(toServer)).IsTrue();
		await Assert.That((await atClient).AsSpan().SequenceEqual(toClient)).IsTrue();

		static async Task WriteInPiecesAsync(PipeWriter writer, byte[] data, int seed)
		{
			Random random = new(seed);
			int offset = 0;
			while (offset < data.Length)
			{
				int length = Math.Min(data.Length - offset, random.Next(4) switch { 0 => random.Next(1, 16), 1 => random.Next(16, 2000), 2 => random.Next(2000, 20_000), _ => random.Next(20_000, 70_000) });
				Write(writer, data.AsSpan(offset, length));
				offset += length;
				if (random.Next(3) is not 0 || offset == data.Length)
				{
					await writer.FlushAsync();
				}
			}
		}
	}

	[Test]
	public async Task Read_WaitsForMoreOnceAllIsExamined_AndReturnsAtOnceOtherwise(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		PipeReader input = connection.Server.Input;
		await WriteAsync(connection.Client.Output, "abcdef"u8.ToArray());

		ReadResult first = await input.ReadAsync(cancellationToken);
		string firstData = Text(first.Buffer);
		// Examining the entire buffer without consuming it makes the next read wait for more data.
		input.AdvanceTo(first.Buffer.Start, first.Buffer.End);
		Task<ReadResult> waiting = input.ReadAsync(cancellationToken).AsTask();
		bool waitedForMore = !await CompletesWithinAsync(waiting, Pause);
		await WriteAsync(connection.Client.Output, "ghi"u8.ToArray());
		ReadResult second = await waiting;
		string secondData = Text(second.Buffer);
		// Examining only the consumed prefix makes the unread suffix immediately available.
		input.AdvanceTo(second.Buffer.GetPosition(3));
		ValueTask<ReadResult> rest = input.ReadAsync(cancellationToken);
		bool restAtOnce = rest.IsCompleted;
		ReadResult third = await rest;
		string thirdData = Text(third.Buffer);
		input.AdvanceTo(third.Buffer.End);

		await Assert.That(firstData).IsEqualTo("abcdef");
		await Assert.That(waitedForMore).IsTrue();
		await Assert.That(secondData).IsEqualTo("abcdefghi");
		await Assert.That(restAtOnce).IsTrue();
		await Assert.That(thirdData).IsEqualTo("defghi");
	}

	[Test]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ReadThatTheInboundPumpCompletes_ContinuesOffThePump_SoThatTheApplicationMayWaitThereForTheNextRead(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken, protocol: protocol);
		PipeReader input = connection.Server.Input;
		TaskCompletionSource readingBody = new(TaskCreationOptions.RunContinuationsAsynchronously);

		async Task<bool> ReadRequestAsync()
		{
			// The head of a request, which the inbound pump completes once it arrives; then a read of the body that blocks, as Request.Body.Read with AllowSynchronousIO, or Request.Form, makes of ReadAsync.
			ReadResult head = await input.ReadAsync(cancellationToken).ConfigureAwait(false);
			input.AdvanceTo(head.Buffer.End);
			Task<ReadResult> body = input.ReadAsync(cancellationToken).AsTask();
			readingBody.SetResult();
			// The application blocks on the read, which is what the test is of.
#pragma warning disable CA1849
			bool read = body.Wait(Patience, cancellationToken);
#pragma warning restore CA1849
			// Observe the body task's disposal failure if the timeout ends the wait first.
			_ = body.ContinueWith(static task => task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
			return read;
		}

		// The read of the head waits before anything arrives, so that the inbound pump completes it; the body comes in a record of its own.
		Task<bool> application = ReadRequestAsync();
		await WriteAsync(connection.Client.Output, "GET / HTTP/1.1\r\nContent-Length: 4\r\n\r\n"u8.ToArray());
		await readingBody.Task.WaitAsync(Patience, cancellationToken);
		await WriteAsync(connection.Client.Output, "body"u8.ToArray());

		// The continuation of the first read runs off the pump's stack, which then goes on to read the body.
		await Assert.That(await application.WaitAsync(2 * Patience, cancellationToken)).IsTrue();
	}

	[Test]
	public async Task TryRead_TakesWhatIsDecrypted_AndDoesNotReadTheTransport(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		PipeReader input = connection.Server.Input;
		await WriteAsync(connection.Client.Output, "abc"u8.ToArray());
		await Connection.WaitUntilDeliveredAsync(connection.ClientTransport, cancellationToken);

		// The record is in the transport, but TryRead decrypts nothing, as answering what it reads could take a write that it cannot wait for.
		bool before = input.TryRead(out _);
		ReadResult read = await input.ReadAsync(cancellationToken);
		input.AdvanceTo(read.Buffer.GetPosition(1));
		bool after = input.TryRead(out ReadResult tried);
		string rest = Text(tried.Buffer);
		input.AdvanceTo(tried.Buffer.End);

		await Assert.That(before).IsFalse();
		await Assert.That(after).IsTrue();
		await Assert.That(rest).IsEqualTo("bc");
	}

	[Test]
	public async Task TryRead_OnceTheApplicationExaminedAll_ReturnsFalse_AsAPipesDoes(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		PipeReader input = connection.Server.Input;
		await WriteAsync(connection.Client.Output, "abc"u8.ToArray());
		ReadResult read = await input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		// Examined all and consumed part, as a parser that needs more does: TryRead then returns false, as a Pipe's does, or a parser that tries TryRead first would take the same result again and again rather than wait with ReadAsync.
		input.AdvanceTo(read.Buffer.GetPosition(1), read.Buffer.End);
		bool tried = input.TryRead(out ReadResult again);
		if (tried)
		{
			input.AdvanceTo(again.Buffer.Start, again.Buffer.End);
		}

		await WriteAsync(connection.Client.Output, "def"u8.ToArray());
		ReadResult more = await input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string text = Text(more.Buffer);
		input.AdvanceTo(more.Buffer.End);

		await Assert.That(tried).IsFalse();
		await Assert.That(text).IsEqualTo("bcdef");
	}

	[Test]
	[Covers("9846-6.1-9")]
	public async Task TryRead_OnceTheTransportEndedWithoutCloseNotify_ThrowsAsReadAsyncDoes(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		connection.ServerTransport.EndInput();
		Exception? read = await ProtocolTransports.CaptureAsync(connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken));
		// RFC 9846, Section 6.1: a truncation is never the end of the data, whichever read looks; a Pipe's TryRead throws its writer's failure too.
		Exception? tried = await ProtocolTransports.CaptureAsync(Task.Run(() => connection.Server.Input.TryRead(out _), cancellationToken));

		await Assert.That(read).IsTypeOf<IOException>();
		await Assert.That(tried).IsSameReferenceAs(read);
	}

	[Test]
	public async Task CancelPendingRead_EndsTheReadThatWaits_OrTheNextOne(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		PipeReader input = connection.Server.Input;

		ValueTask<ReadResult> pending = input.ReadAsync(cancellationToken);
		await Task.Delay(Pause, cancellationToken);
		input.CancelPendingRead();
		ReadResult canceled = await pending.AsTask().WaitAsync(Patience, cancellationToken);
		input.AdvanceTo(canceled.Buffer.End);
		// No read waits: the next one returns canceled at once.
		input.CancelPendingRead();
		ValueTask<ReadResult> next = input.ReadAsync(cancellationToken);
		bool nextAtOnce = next.IsCompleted;
		ReadResult nextResult = await next;
		input.AdvanceTo(nextResult.Buffer.End);
		await WriteAsync(connection.Client.Output, "ping"u8.ToArray());
		ReadResult data = await input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string text = Text(data.Buffer);
		input.AdvanceTo(data.Buffer.End);

		await Assert.That(canceled.IsCanceled).IsTrue();
		await Assert.That(nextAtOnce).IsTrue();
		await Assert.That(nextResult.IsCanceled).IsTrue();
		await Assert.That(data.IsCanceled).IsFalse();
		await Assert.That(text).IsEqualTo("ping");
	}

	[Test]
	public async Task Read_WithATokenCanceledBeforeIt_IsCanceled_ThoughPlaintextWaits_AsAPipesIs(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		CancellationToken canceled = new(true);
		PipeReader input = connection.Server.Input;
		await WriteAsync(connection.Client.Output, "ping"u8.ToArray());
		ReadResult first = await input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		// Nothing examined, so the next read returns the plaintext at once, without the transport.
		input.AdvanceTo(first.Buffer.Start);
		ValueTask<ReadResult> read = input.ReadAsync(canceled);
		bool readCanceled = read.IsCanceled;
		Exception? error = await ProtocolTransports.CaptureAsync(read);
		ReadResult next = await input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string text = Text(next.Buffer);
		input.AdvanceTo(next.Buffer.End);

		// As a Pipe's read with a token canceled before it, whatever waits for it: it takes nothing, and the plaintext waits for the next.
		await Assert.That(readCanceled).IsTrue();
		await Assert.That(CanceledBy(error, canceled)).IsTrue();
		await Assert.That(text).IsEqualTo("ping");
	}

	[Test]
	public async Task Read_CanceledWhileItWaitsForTheRestOfARecord_LooksAtNothingThatTheTransportWasAdvancedPast(CancellationToken cancellationToken)
	{
		ReusingReader? reusing = null;
		await using Connection connection = await ConnectAsync(cancellationToken, serverTransport: transport => new Duplex(reusing = new ReusingReader(transport.Input), transport.Output));
		ReusingReader input = reusing ?? throw new InvalidOperationException("The server has no transport.");
		byte[] record = ProtectRecord(connection, "hello"u8.ToArray());
		int advances = input.Advances;
		await connection.ClientTransport.WriteRawAsync(record.AsMemory(0, 10), cancellationToken);
		using CancellationTokenSource cancel = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<ReadResult> canceled = connection.Server.Input.ReadAsync(cancel.Token).AsTask();

		// The read took the first bytes of the record, advanced the transport past them, as examined, and waits for the rest, where its token ends it; the transport reuses what it was advanced past.
		bool waiting = await WaitUntilAsync(() => input.Advances > advances, cancellationToken);
		await cancel.CancelAsync();
		Exception? error = await ProtocolTransports.CaptureAsync(canceled.WaitAsync(Patience, cancellationToken));
		await connection.ClientTransport.WriteRawAsync(record.AsMemory(10), cancellationToken);
		ReadResult result = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string text = Text(result.Buffer);
		connection.Server.Input.AdvanceTo(result.Buffer.End);

		await Assert.That(waiting).IsTrue();
		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That(text).IsEqualTo("hello");
	}

	[Test]
	public async Task Flush_WaitsWhileTheTransportHoldsBack_AndCancelPendingFlushEndsTheWait(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		connection.ClientTransport.HangWrites();

		// The transport does not take the records, as when its peer stopped reading: the flush waits, which tells the application to stop writing.
		Write(connection.Client.Output, "ping"u8);
		ValueTask<FlushResult> flush = connection.Client.Output.FlushAsync(cancellationToken);
		Task<FlushResult> flushing = flush.AsTask();
		bool waited = !await CompletesWithinAsync(flushing, Pause);
		connection.Client.Output.CancelPendingFlush();
		FlushResult canceled = await flushing.WaitAsync(Patience, cancellationToken);

		// The flush of the transport that the cancellation reached ends as canceled, and so does the application's.
		await Assert.That(waited).IsTrue();
		await Assert.That(canceled.IsCanceled).IsTrue();
	}

	[Test]
	public async Task Flush_ThatTheTransportTakesAfterTheApplicationLeftItsBlock_LetsGoOfTheBlock(CancellationToken cancellationToken)
	{
		GatedWriter? gated = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, gated = new GatedWriter(transport.Output)));
		GatedWriter transportOutput = gated ?? throw new InvalidOperationException("The client has no transport.");
		PipeWriter output = connection.Client.Output;
		transportOutput.Gate();

		Write(output, "ping"u8);
		// Lent as the flush commits it, so the block is still the writable one as its bytes are sealed, and stays.
		output.GetMemory();
		Task<FlushResult> flushing = output.FlushAsync(cancellationToken).AsTask();
		bool sealedAll = await WaitUntilAsync(() => transportOutput.Waiting, cancellationToken);
		output.CancelPendingFlush();
		FlushResult canceled = await flushing.WaitAsync(Patience, cancellationToken);
		// A larger hint than the block has room for takes another one, which leaves the sealed one out of the application's reach.
		output.GetMemory(TlsEngine.MaxPlaintextRecordSize + 1);
		output.Advance(0);
		int held = connection.Client.BlocksHeld;
		transportOutput.Open();
		bool released = await WaitUntilAsync(() => connection.Client.BlocksHeld is 1, cancellationToken);

		// The transport's flush ends with the sealed block's plaintext gone, rather than keep it until the application flushes again.
		await Assert.That(sealedAll).IsTrue();
		await Assert.That(canceled.IsCanceled).IsTrue();
		await Assert.That(held).IsEqualTo(2);
		await Assert.That(released).IsTrue();
	}

	[Test]
	public async Task WritesThatFillTwoFullRecords_BorrowedAsOneJustOverARecordAndTheRest_GoOutAsTwoRecords(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		connection.Client.SizesRecords = false;
		PipeWriter output = connection.Client.Output;
		int before = connection.ClientTransport.Written.Length;

		// The second loan fits the block of the first, whose length is a whole number of records, so no record ends at a block's end short of full.
		output.GetSpan(TlsEngine.MaxPlaintextRecordSize + 1).Slice(0, TlsEngine.MaxPlaintextRecordSize + 1).Fill(1);
		output.Advance(TlsEngine.MaxPlaintextRecordSize + 1);
		output.GetSpan(TlsEngine.MaxPlaintextRecordSize - 1).Slice(0, TlsEngine.MaxPlaintextRecordSize - 1).Fill(2);
		output.Advance(TlsEngine.MaxPlaintextRecordSize - 1);
		await output.FlushAsync(cancellationToken);
		await ReadExactlyAsync(connection.Server.Input, 2 * TlsEngine.MaxPlaintextRecordSize, cancellationToken).WaitAsync(Patience, cancellationToken);

		await Assert.That(RecordsSince(connection, before).Count).IsEqualTo(2);
	}

	[Test]
	public async Task CancelPendingFlush_BeforeAFlush_EndsTheNextOne(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		PipeWriter output = connection.Client.Output;

		output.CancelPendingFlush();
		Write(output, "ping"u8);
		FlushResult canceled = await output.FlushAsync(cancellationToken);
		FlushResult next = await output.FlushAsync(cancellationToken);
		byte[] received = await ReadExactlyAsync(connection.Server.Input, 4, cancellationToken).WaitAsync(Patience, cancellationToken);

		// The canceled flush sent nothing, and the next one sent what it held.
		await Assert.That(canceled.IsCanceled).IsTrue();
		await Assert.That(next.IsCanceled).IsFalse();
		await Assert.That(received).IsSequenceEqualTo("ping"u8.ToArray());
	}

	[Test]
	public async Task Flush_WithATokenCanceledBeforeIt_SealsNothing_AndTheNextFlushSendsItAll(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		PipeWriter output = connection.Client.Output;
		Write(output, "ping"u8);
		int before = connection.ClientTransport.Written.Length;

		// As the flush of a Pipe with a token canceled before it: nothing went to the transport, in part or whole, so the sends go on.
		Exception? canceled = await ProtocolTransports.CaptureAsync(output.FlushAsync(new CancellationToken(true)));
		int sent = connection.ClientTransport.Written.Length - before;
		FlushResult next = await output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		byte[] received = await ReadExactlyAsync(connection.Server.Input, 4, cancellationToken).WaitAsync(Patience, cancellationToken);

		await Assert.That(canceled is OperationCanceledException).IsTrue();
		await Assert.That(sent).IsEqualTo(0);
		await Assert.That(next.IsCanceled).IsFalse();
		await Assert.That(received).IsSequenceEqualTo("ping"u8.ToArray());
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Covers("9846-6.1-9")]
	[Arguments(true, false)]
	[Arguments(false, false)]
	[Arguments(true, true)]
	[Arguments(false, true)]
	public async Task CompletingOutput_FlushesWhatWasWrittenThenSendsCloseNotify(bool asynchronously, bool flushCanceled, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		List<TlsAlert> sent = [];
		connection.Client.OnAlertSent(alert => sent.Add(alert));
		byte[] data = RandomNumberGenerator.GetBytes(200_000);
		Write(connection.Client.Output, data);
		if (flushCanceled)
		{
			// No flush waits, so the cancellation is for the next flush, which completing the output does not end, as on a Pipe.
			connection.Client.Output.CancelPendingFlush();
		}

		Task<(byte[] Data, Exception? Error)> reading = ReadToEndAsync(connection.Server.Input, cancellationToken);
		if (asynchronously)
		{
			await connection.Client.Output.CompleteAsync();
		}
		else
		{
			// The test is of the synchronous Complete too.
#pragma warning disable CA1849
			connection.Client.Output.Complete();
#pragma warning restore CA1849
		}

		(byte[] received, Exception? error) = await reading.WaitAsync(Patience, cancellationToken);
		await connection.Client.DisposeAsync();

		// RFC 9846, Section 6.1: the end of the output goes out as close_notify after all the data, never part of it, which the peer reads as the end of the data.
		await Assert.That(error).IsNull();
		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
		await Assert.That(sent).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, false)]);
	}

	[Test]
	public async Task Handshake_WhoseFlushACancellationOfSomeoneElsesEnds_FlushesTheTransportAgain_SoThatTheFlightGoesOut(CancellationToken cancellationToken)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(TestProtocol.TlsPipe13, ClientOptions(TestProtocol.TlsPipe13));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(TestProtocol.TlsPipe13, ServerOptions());
		(MemoryDuplexPipe clientTransport, MemoryDuplexPipe serverTransport) = MemoryDuplexPipe.CreatePair();
		await using (clientTransport)
		await using (serverTransport)
		{
			await using TlsPipe client = new(clientTransport, (TlsConfiguration)clientConfiguration);
			await using TlsPipe server = new(serverTransport, (TlsConfiguration)serverConfiguration);

			// A cancellation the pipe did not ask for ends the transport's first flush, that of the ClientHello, as canceled after the transport took its bytes, as a Pipe takes all that was advanced before it waits for its reader.
			clientTransport.Output.CancelPendingFlush();
			Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
			Exception? wait = await ProtocolTransports.CaptureAsync(Task.WhenAll(clientHandshake, serverHandshake).WaitAsync(Patience, cancellationToken));

			// The flight must reach the peer before the handshake waits for its answer, so the transport is flushed again, as for close_notify.
			await Assert.That(wait).IsNull();
			await Assert.That(await clientHandshake).IsNull();
			await Assert.That(await serverHandshake).IsNull();
		}
	}

	[Test]
	[Arguments(false, true)]
	[Arguments(true, false)]
	[Arguments(true, true)]
	public async Task Handshake_WhoseTransportTakesNothingMoreOrEndsEveryFlushAsCanceled_FailsWithAnIOException_RatherThanWaitForAnAnswer(bool canceled, bool completed, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(TestProtocol.TlsPipe13, ClientOptions(TestProtocol.TlsPipe13));
		Pipe input = new();
		Pipe output = new();
		HookedWriter transportOutput = new(output.Writer) { ReportsCompleted = completed };
		if (canceled)
		{
			// Bounded, so that a handshake that flushes the transport again without end would end all the same.
			transportOutput.CancelFlushes(100);
		}

		await using TlsPipe client = new(new Duplex(input.Reader, transportOutput), (TlsConfiguration)clientConfiguration);
		Exception? error = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken)).WaitAsync(Patience, cancellationToken);
		int flushes = transportOutput.Flushes;
		await input.Writer.CompleteAsync();
		await output.Reader.CompleteAsync();

		// A handshake whose flight cannot reach the peer fails rather than wait for an answer: the transport took nothing more, which wins over a cancellation that comes with it, or ended its flush as canceled again once it was flushed again.
		await Assert.That(error).IsTypeOf<IOException>();
		await Assert.That(flushes).IsEqualTo(completed ? 1 : 2);
	}

	[Test]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task HandshakeGivenUpAfterTheOutputCompleted_SendsUserCanceledAndCloseNotifyOnce(TestProtocol protocol, bool withError, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		(MemoryDuplexPipe clientTransport, MemoryDuplexPipe serverTransport) = MemoryDuplexPipe.CreatePair();
		await using (clientTransport)
		await using (serverTransport)
		{
			TlsPipe pipe = new(clientTransport, (TlsConfiguration)configuration);
			using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
			Task handshake = pipe.HandshakeAsync(giveUp.Token).AsTask();
			ReadResult hello = await serverTransport.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
			serverTransport.Input.AdvanceTo(hello.Buffer.End);

			// The output ends before any data went out, so nothing is truncated and the handshake given up still tells the peer; the close_notify that a completion without an error asked for is the one after user_canceled.
			await pipe.Output.CompleteAsync(withError ? new IOException("The application gave up its output.") : null);
			await giveUp.CancelAsync();
			await Assert.That(async () => await handshake.WaitAsync(Patience, cancellationToken)).Throws<OperationCanceledException>();
			await pipe.DisposeAsync();

			IEnumerable<TlsAlertDescription> alerts = ConformanceHandshake.TlsRecords(clientTransport.Written)
				.Where(static record => record is { Type: ContentType.Alert, Payload.Length: 2 })
				.Select(static record => (TlsAlertDescription)record.Payload[1]);
			await Assert.That(alerts).IsSequenceEqualTo([TlsAlertDescription.UserCanceled, TlsAlertDescription.CloseNotify]);
		}
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task OutputCompletedBeforeOrDuringTheHandshake_SendsCloseNotifyAsTheHandshakeCompletes_WithoutCompleteAsyncWaitingForEither(TestProtocol protocol, bool during, CancellationToken cancellationToken)
	{
		await using Connection connection = new(protocol, ClientOptions(protocol), ServerOptions(), MemoryDuplexPipe.DefaultSegmentLength, null, null, null, null);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		// During the handshake, the client waits for the server's answer to its ClientHello.
		Task? clientHandshake = during ? connection.Client.HandshakeAsync(timeout.Token).AsTask() : null;
		ValueTask completion = connection.Client.Output.CompleteAsync();
		bool atOnce = completion.IsCompleted;
		await completion;
		await Task.WhenAll(clientHandshake ?? connection.Client.HandshakeAsync(timeout.Token).AsTask(), connection.Server.HandshakeAsync(timeout.Token).AsTask());
		ReadResult end = await connection.Server.Input.ReadAsync(timeout.Token);
		connection.Server.Input.AdvanceTo(end.Buffer.End);
		await WriteAsync(connection.Server.Output, "late"u8.ToArray());
		await connection.Server.Output.CompleteAsync();
		(byte[] late, Exception? error) = await ReadToEndAsync(connection.Client.Input, timeout.Token);

		// The close_notify goes out with the handshake's last messages, not once the client is disposed.
		// In TLS 1.3 the client reads on what the server sends; in TLS 1.2 the server answered with a close_notify of its own (RFC 5246, Section 7.2.1).
		await Assert.That(atOnce).IsTrue();
		await Assert.That(end.IsCompleted).IsTrue();
		await Assert.That(error).IsNull();
		await Assert.That(Text(new ReadOnlySequence<byte>(late))).IsEqualTo(protocol is TestProtocol.TlsPipe13 ? "late" : "");
	}

	[Test]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task CompleteAsyncOnceTheHandshakeCompleted_WaitsForTheTransportToTakeTheCloseNotifyThatACompletionBeforeItAskedFor(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = new(protocol, ClientOptions(protocol), ServerOptions(), MemoryDuplexPipe.DefaultSegmentLength, null, null, null, null);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		TaskCompletionSource closeNotifySealed = new(TaskCreationOptions.RunContinuationsAsynchronously);
		connection.Client.OnAlertSent(alert =>
		{
			if (alert.Description is TlsAlertDescription.CloseNotify)
			{
				// The transport holds the flush that takes it.
				connection.ClientTransport.HangWrites();
				closeNotifySealed.TrySetResult();
			}
		});
		await connection.Client.Output.CompleteAsync();

		Task handshakes = Task.WhenAll(connection.Client.HandshakeAsync(timeout.Token).AsTask(), connection.Server.HandshakeAsync(timeout.Token).AsTask());
		await closeNotifySealed.Task.WaitAsync(timeout.Token);
		Task again = connection.Client.Output.CompleteAsync().AsTask();
		bool waits = !again.IsCompleted;
		connection.ClientTransport.ReleaseWrites();
		await again.WaitAsync(timeout.Token);
		await handshakes.WaitAsync(timeout.Token);
		ReadResult end = await connection.Server.Input.ReadAsync(timeout.Token);

		// Once the handshake completed, the close_notify is on its way, as after a completion that came then.
		await Assert.That(waits).IsTrue();
		await Assert.That(end.IsCompleted).IsTrue();
	}

	[Test]
	[Covers("9846-6.1-9")]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task OutputCompletedWithAnExceptionBeforeTheHandshake_SendsNoCloseNotify_SoThatThePeerSeesATruncation(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = new(protocol, ClientOptions(protocol), ServerOptions(), MemoryDuplexPipe.DefaultSegmentLength, null, null, null, null);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		List<TlsAlert> sent = [];
		connection.Client.OnAlertSent(alert => sent.Add(alert));

		await connection.Client.Output.CompleteAsync(new InvalidOperationException("The request failed."));
		await Task.WhenAll(connection.Client.HandshakeAsync(timeout.Token).AsTask(), connection.Server.HandshakeAsync(timeout.Token).AsTask());
		await connection.Client.DisposeAsync();
		Exception? end = await ProtocolTransports.CaptureAsync(connection.Server.Input.ReadAsync(timeout.Token));

		await Assert.That(sent).IsEmpty();
		await Assert.That(end).IsTypeOf<IOException>();
	}

	[Test]
	[Arguments(1, false)]
	[Arguments(100, false)]
	[Arguments(0, true)]
	[Arguments(1, true)]
	public async Task NegotiateClientCertificate_WhoseRequestTheTransportCancelsOrTakesNoMore_FlushesItAgainOnce_OrFailsWithAnIOException(int canceledFlushes, bool completed, CancellationToken cancellationToken)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(TestProtocol.TlsPipe13, ClientOptionsWithCertificate(certificate, TestProtocol.TlsPipe13));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(TestProtocol.TlsPipe13, ServerOptionsTrusting(certificate, required: false));
		(MemoryDuplexPipe clientTransport, MemoryDuplexPipe serverTransport) = MemoryDuplexPipe.CreatePair();
		await using (clientTransport)
		await using (serverTransport)
		{
			HookedWriter transportOutput = new(serverTransport.Output);
			await using TlsPipe client = new(clientTransport, (TlsConfiguration)clientConfiguration);
			await using TlsPipe server = new(new Duplex(serverTransport.Input, transportOutput), (TlsConfiguration)serverConfiguration);
			using CancellationTokenSource timeout = Within(Patience, cancellationToken);
			await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
			int before = transportOutput.Flushes;
			transportOutput.ReportsCompleted = completed;
			transportOutput.CancelFlushes(canceledFlushes);
			Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token));

			// The transport publishes even a canceled flush. Only let the client answer after a successful retry, never ahead of a failed flush.
			bool retrySucceeds = canceledFlushes is 1 && !completed;
			Task reading = Task.CompletedTask;
			if (retrySucceeds)
			{
				await Assert.That(await WaitUntilAsync(() => transportOutput.Flushes >= before + 2, timeout.Token)).IsTrue();
				reading = ReadToEndAsync(client.Input, timeout.Token);
			}

			Exception? error = await negotiation;
			int flushes = transportOutput.Flushes - before;
			Certificate? remote = error is null ? server.ConnectionInfo?.RemoteCertificate : null;
			transportOutput.CancelFlushes(0);
			transportOutput.ReportsCompleted = false;
			await server.DisposeAsync();
			await reading;

			// The request must reach the client before the negotiation waits for its answer: flushed again once for a cancellation alone, and otherwise the negotiation fails at once.
			await Assert.That(flushes).IsEqualTo(completed ? 1 : 2);
			if (retrySucceeds)
			{
				await Assert.That(error).IsNull();
				await Assert.That(remote).IsNotNull();
			}
			else
			{
				await Assert.That(error).IsTypeOf<IOException>();
			}
		}
	}

	[Test]
	public async Task FlushAfterTheTransportTookNothingMore_DropsWhatWasWritten_AndSaysSoAgain(CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		transportOutput.ReportsCompleted = true;
		Write(connection.Client.Output, "ping"u8);
		FlushResult first = await connection.Client.Output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		int before = transportOutput.Flushes;

		// An application that writes on, as a server may until it sees the result: what it writes goes nowhere, as into a pipe whose reader completed, which tells it again rather than throw.
		Write(connection.Client.Output, "late"u8);
		FlushResult second = await connection.Client.Output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		FlushResult empty = await connection.Client.Output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);

		await Assert.That(first.IsCompleted).IsTrue();
		await Assert.That(second.IsCompleted).IsTrue();
		await Assert.That(empty.IsCompleted).IsTrue();
		await Assert.That(transportOutput.Flushes).IsEqualTo(before);
		await Assert.That(connection.Client.Output.UnflushedBytes).IsEqualTo(0);
		await Assert.That(connection.Client.BlocksHeld).IsEqualTo(0);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-6.1-9")]
	public async Task CompletingOutputWithAnException_SendsNothingMore_SoThatThePeerSeesATruncation(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		List<TlsAlert> sent = [];
		connection.Client.OnAlertSent(alert => sent.Add(alert));
		await WriteAsync(connection.Client.Output, "start"u8.ToArray());
		byte[] start = await ReadExactlyAsync(connection.Server.Input, 5, cancellationToken).WaitAsync(Patience, cancellationToken);

		// A response that failed half way: what was written is dropped, and disposing sends no close_notify, so the transport ends without one.
		Write(connection.Client.Output, "rest of a response that failed"u8);
		await connection.Client.Output.CompleteAsync(new InvalidOperationException("The response failed."));
		await connection.Client.DisposeAsync();
		Exception? end = await ProtocolTransports.CaptureAsync(connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken));

		await Assert.That(start).IsSequenceEqualTo("start"u8.ToArray());
		await Assert.That(sent).IsEmpty();
		await Assert.That(end).IsTypeOf<IOException>();
	}

	[Test]
	[Covers("9846-6.1-9")]
	public async Task TransportEndingWithoutCloseNotify_DeliversTheDataBeforeIt_ThenThrows(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		await connection.Client.Output.CompleteAsync(new InvalidOperationException("The response failed."));
		await connection.ClientTransport.WriteRawAsync(ProtectRecord(connection, "last"u8.ToArray()), cancellationToken);
		await connection.ClientTransport.DisposeAsync();

		// The record and the end of the transport arrive together: the read returns the data, and the next one, which needs more, throws.
		ReadResult data = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string text = Text(data.Buffer);
		bool completed = data.IsCompleted;
		connection.Server.Input.AdvanceTo(data.Buffer.End);
		Exception? end = await ProtocolTransports.CaptureAsync(connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken));

		await Assert.That(text).IsEqualTo("last");
		await Assert.That(completed).IsFalse();
		await Assert.That(end).IsTypeOf<IOException>();
	}

	[Test]
	[Covers("9846-6-1")]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task TransportThatEnds_HasTheRecordsThatItStillHoldsRead_UpToTheCloseNotify(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		// Pipes that hold back no writer, so all the client sends waits in the server's transport, more than the reader decrypts ahead, by the time the server's first read finds that the transport ended.
		PipeOptions unbounded = new(pauseWriterThreshold: 0, resumeWriterThreshold: 0, useSynchronizationContext: false);
		Pipe toServer = new(unbounded);
		Pipe toClient = new(unbounded);
		await using TlsPipe client = new(new Duplex(toClient.Reader, toServer.Writer), (TlsConfiguration)clientConfiguration);
		await using TlsPipe server = new(new Duplex(toServer.Reader, toClient.Writer), (TlsConfiguration)serverConfiguration);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());

		// The client sends twice what the reader decrypts ahead and close_notify, and closes its end, as a client that sends a request and goes.
		byte[] data = RandomNumberGenerator.GetBytes(128 * 1024);
		await WriteAsync(client.Output, data);
		await client.Output.CompleteAsync();
		await toServer.Writer.CompleteAsync();
		(byte[] received, Exception? error) = await ReadToEndAsync(server.Input, timeout.Token);

		// RFC 9846, Section 6: the records that the transport still holds come before its end, close_notify among them, which ends the data.
		await Assert.That(error).IsNull();
		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
	}

	[Test]
	public async Task CompletingInput_LetsGoOfThePlaintext_AndReadsThrow(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		await WriteAsync(connection.Client.Output, "unread"u8.ToArray());
		ReadResult read = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		int held = connection.Server.BlocksHeld;
		connection.Server.Input.AdvanceTo(read.Buffer.Start);

		await connection.Server.Input.CompleteAsync();

		await Assert.That(held).IsEqualTo(1);
		await Assert.That(connection.Server.BlocksHeld).IsEqualTo(0);
		await Assert.That(async () => await connection.Server.Input.ReadAsync(cancellationToken)).Throws<InvalidOperationException>();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task CompletingInput_AfterOrDuringAClientCertificateNegotiation_LetsGoOfTheDataThatArrivedDuringIt_Cleared(bool during, CancellationToken cancellationToken)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(certificate, required: false);
		HeldValidator validator = new(serverOptions.CertificateValidator ?? throw new InvalidOperationException("The server has no validator."));
		serverOptions.CertificateValidator = validator;
		if (!during)
		{
			validator.Release.SetResult();
		}

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.TlsPipe13, ClientOptionsWithCertificate(certificate, TestProtocol.TlsPipe13), serverOptions, cancellationToken);
		TlsPipe server = transports.Server.GetConnection<TlsPipe>();
		CheckingPool pool = new();
		server.BlockPool = pool;
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		// Data that the client sends before it reads the request, which the negotiation keeps for the reads to come; the client's read answers the request.
		await transports.Client.SendAsync("early"u8.ToArray(), timeout.Token);
		Task<int> reading = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		Task negotiation = server.NegotiateClientCertificateAsync(timeout.Token).AsTask();
		try
		{
			// The negotiation validates the client's answer, which came after the data, and holds the read gate meanwhile, under which it decrypts.
			await (during ? validator.Started.Task : negotiation).WaitAsync(timeout.Token);
			long kept = pool.HeldBytes;
			await server.Input.CompleteAsync();
			validator.Release.TrySetResult();
			await negotiation.WaitAsync(timeout.Token);

			// No read takes the data any more, so it goes back cleared once the negotiation let go of the gate, at once when it is done, rather than when the pipe is disposed.
			await Assert.That(kept).IsGreaterThan(0L);
			await Assert.That(pool.HeldBytes).IsEqualTo(0L);
			await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
		}
		finally
		{
			validator.Release.TrySetResult();
			await ProtocolTransports.CaptureAsync(negotiation);
			await server.Output.CompleteAsync();
			await ProtocolTransports.CaptureAsync(reading);
		}
	}

	[Test]
	public async Task NegotiateClientCertificate_WhileMoreThanTheReadAheadWaits_CompletesThoughTheReadIsCanceledMeanwhile(CancellationToken cancellationToken)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(certificate, required: false);
		HeldValidator validator = new(serverOptions.CertificateValidator ?? throw new InvalidOperationException("The server has no validator."));
		serverOptions.CertificateValidator = validator;
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.TlsPipe13, ClientOptionsWithCertificate(certificate, TestProtocol.TlsPipe13), serverOptions, cancellationToken);
		TlsPipe server = transports.Server.GetConnection<TlsPipe>();
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		// The application examines part of a message, more than the pipe and a negotiation read ahead, and leaves it in the pipe, so that only its next read lets the answer be read.
		byte[] part = new byte[128 * 1024];
		Task sending = transports.Client.SendAsync(part, timeout.Token).AsTask();
		ReadResult held = await server.Input.ReadAtLeastAsync(part.Length, timeout.Token);
		server.Input.AdvanceTo(held.Buffer.Start, held.Buffer.End);
		await sending;
		using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
		Task<Exception?> reading = ProtocolTransports.CaptureAsync(server.Input.ReadAsync(stop.Token));
		// The client's read answers the request.
		_ = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token));
		Task negotiation = server.NegotiateClientCertificateAsync(timeout.Token).AsTask();
		await validator.Started.Task.WaitAsync(timeout.Token);
		await stop.CancelAsync();
		Exception? canceled = await reading;
		validator.Release.SetResult();
		await negotiation;

		// Nothing wants a record by the time the certificate is validated, yet the engine is called once more, to take up the validation.
		await Assert.That(canceled).IsAssignableTo<OperationCanceledException>();
		await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(certificate.Thumbprint);
	}

	[Test]
	public async Task IdleConnection_HoldsNoBuffer(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		byte[] data = RandomNumberGenerator.GetBytes(100_000);

		// Read as it is written: what the transports hold before the reader takes it is bounded, as over a socket.
		Task write = WriteAsync(connection.Client.Output, data);
		byte[] received = await ReadExactlyAsync(connection.Server.Input, data.Length, cancellationToken).WaitAsync(Patience, cancellationToken);
		await write.WaitAsync(Patience, cancellationToken);
		// Each end with a read pending, as an idle server keeps one for the next request.
		using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<ReadResult> clientRead = connection.Client.Input.ReadAsync(stop.Token).AsTask();
		Task<ReadResult> serverRead = connection.Server.Input.ReadAsync(stop.Token).AsTask();
		await Task.Delay(Pause, cancellationToken);
		await WaitUntilAsync(() => connection.Client.BlocksHeld is 0 && connection.Server.BlocksHeld is 0, cancellationToken);
		int clientBlocks = connection.Client.BlocksHeld;
		int serverBlocks = connection.Server.BlocksHeld;
		bool pending = !clientRead.IsCompleted && !serverRead.IsCompleted;
		// The reads end before the connection goes, rather than fail with it once no one looks at them.
		await stop.CancelAsync();
		Exception? clientEnd = await ProtocolTransports.CaptureAsync(clientRead.WaitAsync(Patience, cancellationToken));
		Exception? serverEnd = await ProtocolTransports.CaptureAsync(serverRead.WaitAsync(Patience, cancellationToken));

		// The plaintext went back to the pool once sealed or consumed; what an idle connection keeps is the engine's state alone.
		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
		await Assert.That(clientBlocks).IsEqualTo(0);
		await Assert.That(serverBlocks).IsEqualTo(0);
		await Assert.That(pending).IsTrue();
		await Assert.That(clientEnd is OperationCanceledException).IsTrue();
		await Assert.That(serverEnd is OperationCanceledException).IsTrue();
	}

	[Test]
	public async Task Buffers_GoBackToThePoolCleared(CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		await using (Connection connection = await ConnectAsync(cancellationToken, pool: pool))
		{
			byte[] data = RandomNumberGenerator.GetBytes(50_000);
			await WriteAsync(connection.Client.Output, data);
			await ReadExactlyAsync(connection.Server.Input, data.Length, cancellationToken).WaitAsync(Patience, cancellationToken);
			await WriteAsync(connection.Client.Output, "unread"u8.ToArray());
			ReadResult unread = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
			connection.Server.Input.AdvanceTo(unread.Buffer.Start);
			PipeWriter output = connection.Server.Output;
			// Written beyond what was advanced, as a serializer that gives up on a value may.
			output.GetMemory(100).Span.Slice(0, 100).Fill(0xAB);
			output.Advance(10);
			await output.FlushAsync(cancellationToken);
			await ReadExactlyAsync(connection.Client.Input, 10, cancellationToken).WaitAsync(Patience, cancellationToken);
			// Written and never advanced, before a larger hint than the block has room for takes another one.
			output.GetMemory(100).Span.Slice(0, 100).Fill(0xCD);
			output.GetMemory(TlsEngine.MaxPlaintextRecordSize + 1);
			output.Advance(0);
		}

		// Every plaintext buffer went back cleared, including the one holding what was not read and what the application wrote without advancing, as other connections rent them next.
		await Assert.That(pool.Rented).IsGreaterThan(0);
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task Disposing_OverATransportWhoseCompletionThrows_LetsGoOfTheBlocksAll_AndThrowsIt(bool input, CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		IOException failure = new("The transport failed to complete.");
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool, serverTransport: transport => input
			? new Duplex(new FailingCompletionReader(transport.Input, failure), transport.Output)
			: new Duplex(transport.Input, new FailingCompletionWriter(transport.Output, failure)));
		// Plaintext that the application read and left for later, and plaintext that it wrote and did not flush, in blocks of the pool.
		await WriteAsync(connection.Client.Output, "unread"u8.ToArray());
		ReadResult read = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		connection.Server.Input.AdvanceTo(read.Buffer.Start);
		Write(connection.Server.Output, "unsent"u8);
		int held = connection.Server.BlocksHeld;

		// What the transport throws reaches the caller, and none of the steps of disposing is left out for it.
		Exception? error = await ProtocolTransports.CaptureAsync(connection.Server.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));

		await Assert.That(held).IsEqualTo(2);
		await Assert.That(error).IsSameReferenceAs(failure);
		await Assert.That(connection.Server.BlocksHeld).IsEqualTo(0);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	public async Task Disposing_LeavesTheResultThatTheApplicationHolds_UntilItAdvancesPastIt(CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool);
		byte[] data = RandomNumberGenerator.GetBytes(1000);
		await WriteAsync(connection.Client.Output, data);
		ReadResult result = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);

		// The application looks at its result's buffer after disposing, as a handler the connection's end interrupts may: the buffer stays its own, and goes back to the shared pool once the application is done with it.
		await connection.Server.DisposeAsync();
		ReadOnlyMemory<byte> block = result.Buffer.First;
		bool kept = pool.IsOut(block);
		byte[] held = result.Buffer.ToArray();
		connection.Server.Input.AdvanceTo(result.Buffer.End);

		await Assert.That(kept).IsTrue();
		await Assert.That(held.AsSpan().SequenceEqual(data)).IsTrue();
		await Assert.That(pool.IsOut(block)).IsFalse();
		await Assert.That(connection.Server.BlocksHeld).IsEqualTo(0);
	}

	[Test]
	public async Task Disposing_LeavesTheMemoryThatGetMemoryLent_UntilTheApplicationCompletesTheOutput(CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool);
		Memory<byte> lent = connection.Client.Output.GetMemory(100);

		// The application may still write into what GetMemory lent, until it advances or completes the output.
		await connection.Client.DisposeAsync();
		bool kept = pool.IsOut(lent);
		await connection.Client.Output.CompleteAsync();

		await Assert.That(kept).IsTrue();
		await Assert.That(pool.IsOut(lent)).IsFalse();
		await Assert.That(connection.Client.BlocksHeld).IsEqualTo(0);
	}

	[Test]
	[Arguments(0)]
	[Arguments(32)]
	public async Task Disposing_LeavesTheMemoryThatGetMemoryLent_UntilTheApplicationAdvances(int advanced, CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool);
		Memory<byte> lent = connection.Client.Output.GetMemory(32);
		lent.Span.Slice(0, 32).Fill(0x5A);

		// The application is done with what GetMemory lent once it advances, which goes back cleared; what it advanced past goes nowhere, as nothing is sent.
		await connection.Client.DisposeAsync();
		bool kept = pool.IsOut(lent);
		Exception? advance = await ProtocolTransports.CaptureAsync(Task.Run(() => connection.Client.Output.Advance(advanced), cancellationToken));

		await Assert.That(kept).IsTrue();
		await Assert.That(advanced is 0 ? advance is null : advance is ObjectDisposedException).IsTrue();
		await Assert.That(pool.IsOut(lent)).IsFalse();
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
		await Assert.That(connection.Client.BlocksHeld).IsEqualTo(0);
	}

	[Test]
	public async Task Flush_KeepsTheBlockThatGetMemoryLent_ForTheApplicationToWriteIntoAndAdvance(CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool);
		PipeWriter output = connection.Client.Output;
		Write(output, "ab"u8);

		// Memory lent before a flush stays the application's after it, as on a Pipe, until it advances.
		Memory<byte> lent = output.GetMemory(2);
		await output.FlushAsync(cancellationToken);
		bool kept = pool.IsOut(lent);
		"cd"u8.CopyTo(lent.Span);
		output.Advance(2);
		await output.FlushAsync(cancellationToken);
		byte[] received = await ReadExactlyAsync(connection.Server.Input, 4, cancellationToken).WaitAsync(Patience, cancellationToken);

		await Assert.That(kept).IsTrue();
		await Assert.That(Text(new ReadOnlySequence<byte>(received))).IsEqualTo("abcd");
		await Assert.That(connection.Client.BlocksHeld).IsEqualTo(0);
	}

	[Test]
	public async Task Flush_OfManyBlocks_SendsThemInOrder_AndCountsWhatWaitsAsTheyGo(CancellationToken cancellationToken)
	{
		CheckingPool pool = new();
		await using Connection connection = await ConnectAsync(cancellationToken, pool: pool);
		PipeWriter output = connection.Client.Output;
		const int rounds = 3;
		const int blocksPerRound = 200;
		byte[] data = RandomNumberGenerator.GetBytes(rounds * blocksPerRound * TlsEngine.MaxPlaintextRecordSize);
		Task<byte[]> reading = ReadExactlyAsync(connection.Server.Input, data.Length, cancellationToken);
		List<(long Unflushed, int Blocks)> beforeFlushes = [];
		List<(long Unflushed, int Blocks)> afterFlushes = [];
		int offset = 0;
		Memory<byte> lent = default;
		for (int round = 0; round < rounds; ++round)
		{
			// Writes of a block each, flushed together, the first into what GetMemory lent before the last flush, which the flush left to the application.
			for (int block = 0; block < blocksPerRound; ++block)
			{
				ReadOnlySpan<byte> part = data.AsSpan(offset, TlsEngine.MaxPlaintextRecordSize);
				if (round > 0 && block is 0)
				{
					part.Slice(0, 1).CopyTo(lent.Span);
					output.Advance(1);
					part = part.Slice(1);
					offset += 1;
				}

				Write(output, part);
				offset += part.Length;
			}

			// Room lent past what was written, which the flush keeps for the application, as on a Pipe.
			lent = output.GetMemory(1);
			beforeFlushes.Add((output.UnflushedBytes, connection.Client.BlocksHeld));
			await output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
			afterFlushes.Add((output.UnflushedBytes, connection.Client.BlocksHeld));
		}

		output.Advance(0);
		await output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		byte[] received = await reading.WaitAsync(Patience, cancellationToken);

		// Each flush seals all the blocks before the one that was lent, in order, and no block waits once the application is done with what was lent.
		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
		await Assert.That(beforeFlushes).IsSequenceEqualTo(Enumerable.Repeat(((long)blocksPerRound * TlsEngine.MaxPlaintextRecordSize, blocksPerRound + 1), rounds));
		await Assert.That(afterFlushes).IsSequenceEqualTo(Enumerable.Repeat((0L, 1), rounds));
		await Assert.That(output.UnflushedBytes).IsEqualTo(0);
		await Assert.That(connection.Client.BlocksHeld).IsEqualTo(0);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	public async Task Reading_ReadsTheTransportOncePerRecord_AndLeavesAPartialOneExamined(CancellationToken cancellationToken)
	{
		CountingReader? counting = null;
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)), serverTransport: transport => new Duplex(counting = new CountingReader(transport.Input), transport.Output));
		CountingReader transportInput = counting ?? throw new InvalidOperationException("The server has no transport.");
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		const int messages = 20;
		int reads = transportInput.Reads;
		int flushes = transportOutput.Flushes;

		// One request at a time, as over an HTTP/1.1 connection: a record each, which arrives whole.
		for (int index = 0; index < messages; ++index)
		{
			await WriteAsync(connection.Client.Output, new byte[100]);
			await ReadExactlyAsync(connection.Server.Input, 100, cancellationToken).WaitAsync(Patience, cancellationToken);
		}

		int readsPerRecord = transportInput.Reads - reads;
		int flushesPerFlush = transportOutput.Flushes - flushes;

		// A record and half the next arrive together: the read that returns the first leaves the half examined in the transport, so the next read waits for the rest rather than have the transport return the half again at once.
		byte[] first = ProtectRecord(connection, "first"u8.ToArray());
		byte[] second = ProtectRecord(connection, "second"u8.ToArray());
		await connection.ClientTransport.WriteRawAsync((byte[])[.. first, .. second.AsSpan(0, second.Length / 2)], cancellationToken);
		ReadResult whole = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string firstText = Text(whole.Buffer);
		connection.Server.Input.AdvanceTo(whole.Buffer.End);
		bool examinedAll = transportInput.ExaminedAllThatWasLeft;
		reads = transportInput.Reads;
		ValueTask<ReadResult> pending = connection.Server.Input.ReadAsync(cancellationToken);
		await WaitUntilAsync(() => transportInput.Reads > reads, cancellationToken);
		await Task.Delay(Pause, cancellationToken);
		int readsWhileHalf = transportInput.Reads - reads;
		await connection.ClientTransport.WriteRawAsync(second.AsMemory(second.Length / 2), cancellationToken);
		ReadResult rest = await pending.AsTask().WaitAsync(Patience, cancellationToken);
		string secondText = Text(rest.Buffer);
		connection.Server.Input.AdvanceTo(rest.Buffer.End);

		await Assert.That(readsPerRecord).IsEqualTo(messages);
		await Assert.That(flushesPerFlush).IsEqualTo(messages);
		await Assert.That(firstText).IsEqualTo("first");
		await Assert.That(examinedAll).IsTrue();
		await Assert.That(readsWhileHalf).IsEqualTo(1);
		await Assert.That(secondText).IsEqualTo("second");
	}

	[Test]
	public async Task ARecordOfTls12_LongerThanARecordMayBe_LeavesNoPlaintextInTheBlockItOpenedInto(CancellationToken cancellationToken)
	{
		// Arrays longer than asked for, with room for more than a record may hold.
		CheckingPool pool = new(slack: 1024);
		Exception? error;
		await using (Connection connection = await ConnectAsync(cancellationToken, protocol: TestProtocol.TlsPipe12, pool: pool))
		{
			byte[] content = new byte[TlsEngine.MaxPlaintextRecordSize + 300];
			content.AsSpan().Fill(0xA5);

			connection.Server.WithCore(ProtocolTransports.LiftReadLimit);

			// With no limit negotiated, TLS 1.2 finds a record overlong only once it is open.
			Task<ReadResult> read = connection.Server.Input.ReadAsync(cancellationToken).AsTask();
			await connection.ClientTransport.WriteRawAsync(ProtectRecord(connection, content), cancellationToken);
			error = await ProtocolTransports.CaptureAsync(read.WaitAsync(Patience, cancellationToken));
		}

		await Assert.That((error as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[Arguments(TlsEngine.MaxPlaintextRecordSize + 1, 2 * TlsEngine.MaxPlaintextRecordSize)]
	// Past the last whole number of records that an array may hold, where rounding up would pass what an int holds.
	[Arguments((131_071 * TlsEngine.MaxPlaintextRecordSize) + 1, (131_071 * TlsEngine.MaxPlaintextRecordSize) + 1)]
	[Arguments(int.MaxValue, int.MaxValue)]
	public async Task WriteBlockLength_IsAWholeNumberOfRecords_UnlessNoArrayIsThatLong(int needed, int expected, CancellationToken cancellationToken)
	{
		cancellationToken.ThrowIfCancellationRequested();

		await Assert.That(TlsPipe.WriteBlockLength(needed)).IsEqualTo(expected);
	}

	[Test]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task ReadBlocks_OfFullRecords_RequestRoomForOneRecord(TestProtocol protocol, CancellationToken cancellationToken)
	{
		CheckingPool checking = new();
		SizesPool pool = new(checking);
		await using (Connection connection = await ConnectAsync(cancellationToken, protocol: protocol, pool: checking, time: new ManualTimeProvider()))
		{
			// The server's blocks only, those it decrypts into.
			connection.Server.BlockPool = pool;
			// Write far enough past the first records, which start at one segment, to open full-size records.
			await SendAndReceiveAsync(connection, 600_000, cancellationToken);
		}

		int openedLength = TlsEngine.MaxPlaintextRecordSize + (protocol is TestProtocol.TlsPipe13 ? 1 : 0);
		await Assert.That(pool.Largest).IsEqualTo(openedLength);
		await Assert.That(checking.Returned).IsEqualTo(checking.Rented);
		await Assert.That(checking.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	public async Task ApplicationThatExaminesWithoutConsuming_GetsPastTheThreshold(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(30), cancellationToken);
		byte[] data = RandomNumberGenerator.GetBytes(200_000);
		Task write = WriteAsync(connection.Client.Output, data);
		PipeReader input = connection.Server.Input;

		// As a parser that needs the whole message: it examines all and consumes nothing until all is there, past the 64 KiB that the reader decrypts ahead.
		ReadResult result;
		while (true)
		{
			result = await input.ReadAsync(timeout.Token);
			if (result.Buffer.Length >= data.Length)
			{
				break;
			}

			input.AdvanceTo(result.Buffer.Start, result.Buffer.End);
		}

		byte[] received = result.Buffer.ToArray();
		input.AdvanceTo(result.Buffer.End);
		await write.WaitAsync(timeout.Token);

		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
	}

	[Test]
	public async Task FlushAfterThePeersCloseNotify_InTls12_SaysThatThePeerReadsNoMore(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken, protocol: TestProtocol.TlsPipe12);
		await connection.Client.Output.CompleteAsync();
		ReadResult end = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		connection.Server.Input.AdvanceTo(end.Buffer.End);

		// RFC 5246, Section 7.2.1: the server answered with a close_notify of its own and discards what it would write, which the flush tells as a pipe whose reader completed does.
		Write(connection.Server.Output, "late"u8);
		FlushResult flushed = await connection.Server.Output.FlushAsync(cancellationToken);

		await Assert.That(end.IsCompleted).IsTrue();
		await Assert.That(flushed.IsCompleted).IsTrue();
		await Assert.That(connection.Server.Output.UnflushedBytes).IsEqualTo(0);
	}

	[Test]
	[Covers("5246-7.2.1-1")]
	[Covers("9846-6.1-6")]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task FlushOfNothingAfterThePeersCloseNotify_SaysWhatAFlushOfDataSays(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken, protocol: protocol);
		await connection.Client.Output.CompleteAsync();
		ReadResult end = await connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		connection.Server.Input.AdvanceTo(end.Buffer.End);

		// In TLS 1.2 the server answered with a close_notify of its own (RFC 5246, Section 7.2.1), so its flushes, with or without data, report that the peer reads no more; in TLS 1.3 the peer's close_notify closes only the peer's write side (RFC 9846, Section 6.1), and the server writes on.
		FlushResult empty = await connection.Server.Output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		Write(connection.Server.Output, "late"u8);
		FlushResult withData = await connection.Server.Output.FlushAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		string late = protocol is TestProtocol.TlsPipe13 ? Text(new ReadOnlySequence<byte>(await ReadExactlyAsync(connection.Client.Input, 4, cancellationToken).WaitAsync(Patience, cancellationToken))) : "";

		await Assert.That(end.IsCompleted).IsTrue();
		await Assert.That(empty.IsCompleted).IsEqualTo(protocol is TestProtocol.TlsPipe12);
		await Assert.That(withData.IsCompleted).IsEqualTo(empty.IsCompleted);
		await Assert.That(late).IsEqualTo(protocol is TestProtocol.TlsPipe13 ? "late" : "");
	}

	[Test]
	public async Task FlushOfNothingAfterTheEngineFailed_ThrowsWhatAFlushOfDataThrows(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		// A record that does not open fails the server's engine, whose read sends bad_record_mac and throws (RFC 9846, Section 5.2).
		byte[] record = ProtectRecord(connection, "ping"u8.ToArray());
		record[^1] ^= 1;
		await connection.ClientTransport.WriteRawAsync(record, cancellationToken);
		Exception? read = await ProtocolTransports.CaptureAsync(connection.Server.Input.ReadAsync(cancellationToken).AsTask().WaitAsync(Patience, cancellationToken));

		// A flush with nothing to seal ends as one with something to seal does, with the engine's failure, rather than as if the connection went on.
		Exception? empty = await ProtocolTransports.CaptureAsync(connection.Server.Output.FlushAsync(cancellationToken));
		Write(connection.Server.Output, "late"u8);
		Exception? withData = await ProtocolTransports.CaptureAsync(connection.Server.Output.FlushAsync(cancellationToken));

		await Assert.That((read as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
		await Assert.That(empty).IsSameReferenceAs(read);
		await Assert.That(withData).IsSameReferenceAs(read);
	}

	[Test]
	public async Task WritingAfterCompletingOutput_Throws(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken);
		await connection.Client.Output.CompleteAsync();

		await Assert.That(() => connection.Client.Output.GetSpan()).Throws<InvalidOperationException>();
		await Assert.That(async () => await connection.Client.Output.FlushAsync(cancellationToken)).Throws<InvalidOperationException>();
	}

	[Test]
	public async Task ReadingOrWritingBeforeTheHandshake_Throws(CancellationToken cancellationToken)
	{
		await using Connection connection = new(TestProtocol.TlsPipe13, ClientOptions(TestProtocol.TlsPipe13), ServerOptions(), MemoryDuplexPipe.DefaultSegmentLength, null, null, null, null);

		await Assert.That(async () => await connection.Client.Input.ReadAsync(cancellationToken)).Throws<InvalidOperationException>().WithMessageContaining("HandshakeAsync");
		await Assert.That(() => connection.Client.Output.GetMemory()).Throws<InvalidOperationException>().WithMessageContaining("HandshakeAsync");
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	[Covers("9846-5.1-14")]
	public async Task Flush_PacksSmallWritesIntoOneRecord_AndOneSendOfTheTransport(CancellationToken cancellationToken)
	{
		// A clock that does not move, so that the records stay full once the connection is past its first bytes.
		await using Connection connection = await ConnectAsync(cancellationToken, time: new ManualTimeProvider());
		await SendAndReceiveAsync(connection, RecordSizer.BoostThreshold, cancellationToken);
		int before = connection.ClientTransport.Written.Length;

		// Thirty-two writes of 128 bytes before one flush, as a server that writes the parts of a response.
		byte[] block = new byte[128];
		for (int index = 0; index < 32; ++index)
		{
			Write(connection.Client.Output, block);
		}

		await connection.Client.Output.FlushAsync(cancellationToken);
		await ReadExactlyAsync(connection.Server.Input, 32 * 128, cancellationToken).WaitAsync(Patience, cancellationToken);
		ArraySegment<byte[]> sends = new ArraySegment<byte[]>(connection.ClientTransport.Written).Slice(before);
		List<TlsRecord> records = ConformanceHandshake.TlsRecords(sends);

		await Assert.That(sends).HasSingleItem();
		await Assert.That(records).HasSingleItem();
		await Assert.That(records[0].Type).IsEqualTo(ContentType.ApplicationData);
	}

	[Test]
	[Covers("9846-5.1-14")]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task Records_StartAtOneTcpSegment_AndGrowToFullOnes(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken, protocol: protocol, time: new ManualTimeProvider());
		int before = connection.ClientTransport.Written.Length;
		const int length = 300_000;
		await SendAndReceiveAsync(connection, length, cancellationToken);
		List<int> lengths = RecordsSince(connection, before);

		await Assert.That(lengths).IsSequenceEqualTo(GrowingRecords([length], ApplicationRecordOverhead(connection)));
	}

	[Test]
	[Arguments(300_000, 1)]
	[Arguments(10_000, 2)]
	public async Task Records_GoOnGrowing_WhileTheTransportTakesMoreThanASecondToSend(int length, int writes, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, time: time, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		int before = connection.ClientTransport.Written.Length;
		int stalls = 1;
		// The transport's first flush returns only after two seconds, as over a full window or a blocking stream; the connection is busy all the while, which TCP does not count as idle (RFC 5681, Section 4.1), so the records that follow, of this write or the next, keep growing.
		transportOutput.AfterFlush = () =>
		{
			if (Interlocked.Exchange(ref stalls, 0) is 1)
			{
				time.Advance(TimeSpan.FromSeconds(2));
			}
		};

		int[] lengths = [.. Enumerable.Repeat(length, writes)];
		foreach (int write in lengths)
		{
			await SendAndReceiveAsync(connection, write, cancellationToken);
		}

		await Assert.That(stalls).IsEqualTo(0);
		await Assert.That(RecordsSince(connection, before)).IsSequenceEqualTo(GrowingRecords(lengths, ApplicationRecordOverhead(connection)));
	}

	/// <summary>
	/// The lengths of the application data records, without their headers, that a starting connection sends writes of <paramref name="writes" /> bytes in, one after another and none idle for long: a segment's worth at first, a segment more with each record, and full records once 128 KiB of records went out.
	/// </summary>
	internal static List<int> GrowingRecords(int[] writes, int overhead)
	{
		int step = RecordSizer.TcpSegmentEstimate - overhead;
		List<int> expected = [];
		long sent = 0;
		foreach (int length in writes)
		{
			for (int left = length; left > 0;)
			{
				int plaintext = Math.Min(left, sent >= RecordSizer.BoostThreshold ? TlsEngine.MaxPlaintextRecordSize : Math.Min(TlsEngine.MaxPlaintextRecordSize, step * (expected.Count + 1)));
				expected.Add(plaintext + overhead - TlsRecord.HeaderLength);
				sent += plaintext + overhead;
				left -= plaintext;
			}
		}

		return expected;
	}

	/// <summary>The bytes that a record of application data of the client takes beyond its plaintext.</summary>
	private static int ApplicationRecordOverhead(Connection connection)
	{
		int overhead = 0;
		connection.Client.WithCore(core => overhead = core.ApplicationRecordOverhead);
		return overhead;
	}

	[Test]
	public async Task Records_StartAtOneTcpSegmentAgain_AfterHalfASecondWithoutData(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		await using Connection connection = await ConnectAsync(cancellationToken, time: time);
		await SendAndReceiveAsync(connection, 300_000, cancellationToken);

		// Records stay full until half a second has passed since the last send ended; then the connection is idle, as TCP takes a path of a short round trip to be, and records start again from a segment's worth.
		time.Advance(TimeSpan.FromMilliseconds(500) - TimeSpan.FromTicks(1));
		int busy = connection.ClientTransport.Written.Length;
		await SendAndReceiveAsync(connection, 40_000, cancellationToken);
		time.Advance(TimeSpan.FromMilliseconds(500));
		int idle = connection.ClientTransport.Written.Length;
		await SendAndReceiveAsync(connection, 40_000, cancellationToken);
		int overhead = ApplicationRecordOverhead(connection);

		await Assert.That(RecordsSince(connection, busy)[0]).IsEqualTo(TlsEngine.MaxPlaintextRecordSize + overhead - TlsRecord.HeaderLength);
		await Assert.That(RecordsSince(connection, idle)[0]).IsEqualTo(RecordSizer.TcpSegmentEstimate - TlsRecord.HeaderLength);
	}

	[Test]
	public async Task Records_AreFull_WhileSizingIsOff(CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(cancellationToken, time: new ManualTimeProvider());
		int before = connection.ClientTransport.Written.Length;
		connection.Client.SizesRecords = false;
		await SendAndReceiveAsync(connection, 40_000, cancellationToken);

		await Assert.That(RecordsSince(connection, before)[0]).IsEqualTo(TlsEngine.MaxPlaintextRecordSize + ApplicationRecordOverhead(connection) - TlsRecord.HeaderLength);
	}

	[Test]
	[Covers("9846-5.1-14")]
	public async Task FlushThatTheTransportTook_StopsNoSends_WhenTheClockThrowsAsTheSendEnds(CancellationToken cancellationToken)
	{
		FailingClock time = new();
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, time: time, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		// The clock of the client's engine throws once the transport took the flush whole, as the pipe notes the end of the send for the size of the records that follow.
		transportOutput.AfterFlush = () => time.Fails = true;
		byte[] first = RandomNumberGenerator.GetBytes(1000);
		Exception? flushing = await ProtocolTransports.CaptureAsync(WriteAsync(connection.Client.Output, first));
		transportOutput.AfterFlush = null;
		time.Fails = false;
		byte[] second = RandomNumberGenerator.GetBytes(1000);
		Exception? next = await ProtocolTransports.CaptureAsync(WriteAsync(connection.Client.Output, second));

		// The send went through and stands: the flush returns and the next goes out after it, rather than both throw as for a send that left part of a record behind.
		await Assert.That(flushing).IsNull();
		await Assert.That(next).IsNull();
		byte[] received = await ReadExactlyAsync(connection.Server.Input, first.Length + second.Length, cancellationToken).WaitAsync(Patience, cancellationToken);
		await Assert.That(received).IsSequenceEqualTo((byte[])[.. first, .. second]);
	}

	[Test]
	[Covers("9846-5.1-14")]
	public async Task RecordsSealedIntoTheTransport_GoOutOnce_WhenTheClockThrowsAsTheFlushSealsThem(CancellationToken cancellationToken)
	{
		FailingClock time = new();
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, time: time, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		// The clock of the client's engine throws once the first record of the flush is in the transport; a starting connection's records take a TCP segment's worth of plaintext, so the flush seals more after it.
		transportOutput.AfterAdvance = () => time.Fails = true;
		byte[] data = RandomNumberGenerator.GetBytes(4000);
		Exception? flushing = await ProtocolTransports.CaptureAsync(WriteAsync(connection.Client.Output, data));
		transportOutput.AfterAdvance = null;
		time.Fails = false;
		Exception? again = await ProtocolTransports.CaptureAsync(connection.Client.Output.FlushAsync(cancellationToken));
		(byte[] received, Exception? end) = await ReadToEndAsync(connection.Server.Input, cancellationToken).WaitAsync(Patience, cancellationToken);

		// The flush throws what the clock threw, which failed the session with internal_error (RFC 9846, Section 6.2), and so does the next; the peer reads each record sealed into the transport once, rather than its plaintext sealed again, and then the alert.
		await Assert.That(flushing).IsTypeOf<ClockFailure>();
		await Assert.That(again).IsSameReferenceAs(flushing);
		await Assert.That(received.Length).IsGreaterThan(0).And.IsLessThan(data.Length);
		await Assert.That(received.AsSpan().SequenceEqual(data.AsSpan(0, received.Length))).IsTrue();
		await Assert.That((end as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	public async Task FlushWhoseSealingFailed_ThrowsTheFailure_ThoughTheTransportGivesNoRoomForTheAlert(CancellationToken cancellationToken)
	{
		FailingClock time = new();
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, time: time, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		// The clock throws once the first record of the flush is in the transport, failing the session with internal_error; the transport then gives no room for the best-effort alert, as a writer the application completed meanwhile.
		InvalidOperationException noRoom = new("The transport gives no more room.");
		transportOutput.AfterAdvance = () =>
		{
			transportOutput.AfterAdvance = null;
			time.Fails = true;
			transportOutput.BeforeGetSpan = () => throw noRoom;
		};

		Exception? flushing = await ProtocolTransports.CaptureAsync(WriteAsync(connection.Client.Output, RandomNumberGenerator.GetBytes(4000)));
		transportOutput.BeforeGetSpan = null;
		time.Fails = false;

		// The flush throws what the clock threw; the alert the transport gave no room for is lost, as on a closed connection.
		await Assert.That(flushing).IsTypeOf<ClockFailure>();
	}

	/// <summary>Writes <paramref name="length" /> bytes from the client in one flush and has the server read them.</summary>
	private static async Task SendAndReceiveAsync(Connection connection, int length, CancellationToken cancellationToken)
	{
		byte[] data = RandomNumberGenerator.GetBytes(length);
		Task write = WriteAsync(connection.Client.Output, data);
		byte[] received = await ReadExactlyAsync(connection.Server.Input, length, cancellationToken).WaitAsync(Patience, cancellationToken);
		await write.WaitAsync(Patience, cancellationToken);
		if (!received.AsSpan().SequenceEqual(data))
		{
			throw new InvalidOperationException("The data changed on its way.");
		}
	}

	/// <summary>The lengths of the records of application data that the client sent since its transport had <paramref name="before" /> sends, without their headers.</summary>
	private static List<int> RecordsSince(Connection connection, int before)
	{
		return [.. ConformanceHandshake.TlsRecords(new ArraySegment<byte[]>(connection.ClientTransport.Written).Slice(before)).Where(static record => record.Type is ContentType.ApplicationData).Select(static record => record.Payload.Length)];
	}

	/// <summary><paramref name="data" /> as a record of application data under the client's keys, which its pipe does not know of.</summary>
	private static byte[] ProtectRecord(Connection connection, byte[] data)
	{
		byte[] record = [];
		connection.Client.WithCore(core => record = core.ProtectRecord(ContentType.ApplicationData, data));
		return record;
	}

	private static async Task<bool> CompletesWithinAsync(Task task, TimeSpan time)
	{
		return await Task.WhenAny(task, Task.Delay(time)) == task;
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task FlushWhoseTransportFailsAsItTakesASealedRecord_StopsTheSendsWithWhatItThrew_RatherThanSealThePlaintextAgain(bool taken, CancellationToken cancellationToken)
	{
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		IOException failure = new("The transport failed as it took a record.");
		// The transport fails once as the pipe hands it the sealed record, before it takes it or once it took it, as one whose connection breaks as it counts what it was given.
		void Fail()
		{
			transportOutput.BeforeAdvance = null;
			transportOutput.AfterAdvance = null;
			throw failure;
		}

		if (taken)
		{
			transportOutput.AfterAdvance = Fail;
		}
		else
		{
			transportOutput.BeforeAdvance = Fail;
		}

		Write(connection.Client.Output, "ping"u8);
		Exception? flush = await ProtocolTransports.CaptureAsync(connection.Client.Output.FlushAsync(cancellationToken));
		Exception? again = await ProtocolTransports.CaptureAsync(connection.Client.Output.FlushAsync(cancellationToken));
		Exception? completion = await ProtocolTransports.CaptureAsync(connection.Client.Output.CompleteAsync());
		await connection.Client.DisposeAsync();
		(byte[] received, Exception? end) = await ReadToEndAsync(connection.Server.Input, cancellationToken).WaitAsync(Patience, cancellationToken);

		// The record took a sequence number once sealed, so the connection fails with what the transport threw, inside an IOException, rather than seal the plaintext again: the flushes throw it, and so does completing the output, which sends no close_notify.
		// Disposing completes the transport with that exception, so neither close_notify nor the record the transport may hold goes out.
		await Assert.That(flush).IsTypeOf<IOException>();
		await Assert.That(flush?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(again).IsSameReferenceAs(flush);
		await Assert.That(completion).IsSameReferenceAs(flush);
		await Assert.That(received).IsEmpty();
		await Assert.That(end).IsTypeOf<IOException>();
	}

	[Test]
	public async Task Disposing_OverATransportThatFailsToTellWhatItHolds_CompletesItWithWhatTheApplicationCompletedOutputWith(CancellationToken cancellationToken)
	{
		CompletionRecordingWriter? recording = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, recording = new CompletionRecordingWriter(transport.Output)));
		CompletionRecordingWriter transportOutput = recording ?? throw new InvalidOperationException("The client has no transport.");
		// The application completes the output with an exception, after which nothing that the transport holds is to go out; the transport then fails as it is asked how much it holds.
		InvalidOperationException completed = new("The response failed.");
		IOException failure = new("The transport cannot tell what it holds.");
		await connection.Client.Output.CompleteAsync(completed);
		transportOutput.UnflushedBytesFailure = failure;

		Exception? error = await ProtocolTransports.CaptureAsync(connection.Client.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));
		Exception? again = await ProtocolTransports.CaptureAsync(connection.Client.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));

		// Disposing completes the transport all the same, with the exception that has what it holds dropped, as it cannot tell that it holds nothing.
		await Assert.That(error).IsNull();
		await Assert.That(again).IsNull();
		await Assert.That(transportOutput.Completions).IsEqualTo(1);
		await Assert.That(transportOutput.CompletedWith).IsSameReferenceAs(completed);
	}

	[Test]
	[Covers("9846-6.2-6")]
	public async Task HandshakeWhoseTransportFailsToTakeBackWhatItReturned_OnceItReadAnAlert_RaisesTheAlert(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.TlsPipe13);
		clientOptions.LoggerFactory = factory;
		AdvanceFailingReader? input = null;
		await using Connection connection = new(TestProtocol.TlsPipe13, clientOptions, ServerOptions(), MemoryDuplexPipe.DefaultSegmentLength, pool: null, time: null, inner => new Duplex(input = new AdvanceFailingReader(inner.Input), inner.Output), serverTransport: null);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		int raised = 0;
		connection.Client.OnAlertReceived(_ => Interlocked.Increment(ref raised));
		// The server's end answers the ClientHello with user_canceled, a warning the client's engine logs and goes past; the transport then fails as the handshake hands back what it read.
		IOException broke = new("The transport broke as it took back what it returned.");
		input?.FailAdvance(() => log.WithId(7).Count is not 0, broke);
		await connection.ServerTransport.WriteRawAsync((byte[])[(byte)ContentType.Alert, 3, 3, 0, 2, (byte)TlsAlertLevel.Warning, (byte)TlsAlertDescription.UserCanceled], cancellationToken);

		Exception? error = await ProtocolTransports.CaptureAsync(connection.Client.HandshakeAsync(timeout.Token));

		// The handshake throws what the transport threw inside an IOException, logs it once, and still sees the alert it took from the engine before.
		await Assert.That(error).IsTypeOf<IOException>();
		await Assert.That(error?.InnerException).IsSameReferenceAs(broke);
		await Assert.That(log.WithId(7).Count).IsEqualTo(1);
		await Assert.That(log.WithId(3).Count + log.WithId(5).Count).IsEqualTo(1);
		await Assert.That(raised).IsEqualTo(1);
	}

	[Test]
	public async Task HandshakeWhoseTransportThrowsAnObjectDisposedExceptionInThePipesName_LogsTheFailure_AsThePipeIsNotDisposed(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.TlsPipe13);
		clientOptions.LoggerFactory = factory;
		HookedWriter? output = null;
		await using Connection connection = new(TestProtocol.TlsPipe13, clientOptions, ServerOptions(), MemoryDuplexPipe.DefaultSegmentLength, pool: null, time: null, inner => new Duplex(inner.Input, output = new HookedWriter(inner.Output)), serverTransport: null);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		HookedWriter writer = output ?? throw new InvalidOperationException("No writer.");
		// The transport's flush of the ClientHello throws an ObjectDisposedException that names the type of the pipe, as a transport of its own may.
		ObjectDisposedException named = new(typeof(TlsPipe).FullName);
		writer.AfterFlush = () =>
		{
			writer.AfterFlush = null;
			throw named;
		};

		Exception? error = await ProtocolTransports.CaptureAsync(connection.Client.HandshakeAsync(timeout.Token));

		// The pipe was not disposed, though the transport's exception names it: the handshake failed for the transport, whose exception it throws inside an IOException and logs once.
		await Assert.That(error).IsTypeOf<IOException>();
		await Assert.That(error?.InnerException).IsSameReferenceAs(named);
		await Assert.That(log.WithId(3).Count).IsEqualTo(1);
	}

	[Test]
	public async Task AnswerToAKeyUpdate_ThatTheTransportGivesNoRoomFor_FailsTheConnection_WithWhatTheTransportThrewInside(CancellationToken cancellationToken)
	{
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		// The server's KeyUpdate, which asks for one in return, waits in the client's transport, with data after it.
		connection.Server.WithCore(static core => core.UpdateKeys(requestPeerUpdate: true));
		await WriteAsync(connection.Server.Output, "pong"u8.ToArray());
		await Connection.WaitUntilDeliveredAsync(connection.ServerTransport, cancellationToken);
		// The client's transport gives no room for the answer, which the read sends of its own accord, as a writer that failed once.
		IOException failure = new("The transport failed.");
		transportOutput.BeforeGetSpan = () =>
		{
			transportOutput.BeforeGetSpan = null;
			throw failure;
		};

		(byte[] received, Exception? end) = await ReadToEndAsync(connection.Client.Input, cancellationToken).WaitAsync(Patience, cancellationToken);
		Exception? next = await ProtocolTransports.CaptureAsync(WriteAsync(connection.Client.Output, "ping"u8.ToArray()).WaitAsync(Patience, cancellationToken));

		// The send of the answer, which no call waits for, fails the connection with what the transport threw inside: the reads return what came before it, then throw the failure, as the next flush does.
		await Assert.That("pong"u8.StartsWith(received)).IsTrue();
		await Assert.That(end).IsTypeOf<IOException>();
		await Assert.That(end?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(next).IsSameReferenceAs(end);
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	[Covers("9846-4.7.3-5")]
	public async Task CallOfThePipeFromTheTransportsWriterAsThePipeSeals_IsRefused_AndChangesNothingOfTheFlush(CancellationToken cancellationToken)
	{
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		// The server's KeyUpdate, which asks for one in return, waits in the client's transport, with data after it.
		connection.Server.WithCore(static core => core.UpdateKeys(requestPeerUpdate: true));
		await WriteAsync(connection.Server.Output, "pong"u8.ToArray());
		await Connection.WaitUntilDeliveredAsync(connection.ServerTransport, cancellationToken);
		// The transport's writer reads the client's pipe as the flush asks it for room, under the pipe's lock, between sending what the engine queued and sealing the flush's record.
		Exception? refused = null;
		ValueTask<ReadResult>? read = null;
		transportOutput.BeforeGetSpan = () =>
		{
			transportOutput.BeforeGetSpan = null;
			try
			{
				read = connection.Client.Input.ReadAsync(CancellationToken.None);
			}
			catch (Exception exception)
			{
				refused = exception;
			}
		};

		await WriteAsync(connection.Client.Output, "ping"u8.ToArray());
		byte[] received = await ReadExactlyAsync(connection.Server.Input, "ping"u8.Length, cancellationToken).WaitAsync(Patience, cancellationToken);
		byte[] answer = await ReadExactlyAsync(connection.Client.Input, "pong"u8.Length, cancellationToken).WaitAsync(Patience, cancellationToken);

		// The read is refused before it changes anything, and the flush seals its record after what the engine queued, under the keys it took then; the read that follows takes the KeyUpdate and its data.
		await Assert.That(refused).IsTypeOf<InvalidOperationException>();
		await Assert.That(read).IsNull();
		await Assert.That(Text(new ReadOnlySequence<byte>(received))).IsEqualTo("ping");
		await Assert.That(Text(new ReadOnlySequence<byte>(answer))).IsEqualTo("pong");
	}

	[Test]
	public async Task ExportOfKeyingMaterial_FromTheTransportsWriterAsThePipeSeals_IsRefused_WhileTheQueriesAreTaken(CancellationToken cancellationToken)
	{
		HookedWriter? hooked = null;
		await using Connection connection = await ConnectAsync(cancellationToken, clientTransport: transport => new Duplex(transport.Input, hooked = new HookedWriter(transport.Output)));
		HookedWriter transportOutput = hooked ?? throw new InvalidOperationException("The client has no transport.");
		// The transport's writer exports keying material of the client's pipe and reads a query as the flush asks it for room, under the pipe's lock, between the engine calls the flush makes.
		List<Exception?> exports = [];
		bool? authenticated = null;
		transportOutput.BeforeGetSpan = () =>
		{
			transportOutput.BeforeGetSpan = null;
			foreach (bool withContext in (bool[])[false, true])
			{
				try
				{
					if (withContext)
					{
						connection.Client.ExportKeyingMaterial("EXPORTER-test"u8, "context"u8, new byte[32]);
					}
					else
					{
						connection.Client.ExportKeyingMaterial("EXPORTER-test"u8, new byte[32]);
					}

					exports.Add(null);
				}
				catch (Exception exception)
				{
					exports.Add(exception);
				}
			}

			authenticated = connection.Client.ConnectionInfo is not null;
		};

		await WriteAsync(connection.Client.Output, "ping"u8.ToArray());
		byte[] received = await ReadExactlyAsync(connection.Server.Input, "ping"u8.Length, cancellationToken).WaitAsync(Patience, cancellationToken);
		byte[] atClient = new byte[32];
		byte[] atServer = new byte[32];
		connection.Client.ExportKeyingMaterial("EXPORTER-test"u8, atClient);
		connection.Server.ExportKeyingMaterial("EXPORTER-test"u8, atServer);

		// Each export is refused before it reads anything, as are calls from the clock or logger the engine runs within its calls, while the query is answered and the flush seals its record as it would have.
		await Assert.That(exports.Count).IsEqualTo(2);
		foreach (Exception? export in exports)
		{
			await Assert.That(export).IsTypeOf<InvalidOperationException>();
			await Assert.That(export?.Message).IsEqualTo("The TLS connection takes no call that changes it from code that runs within one of its own steps, such as its logger, its clock, the GetSpan or Advance of its transport or the memory of a buffer it was given: make the call once that code returned.");
		}

		await Assert.That(authenticated).IsTrue();
		await Assert.That(Text(new ReadOnlySequence<byte>(received))).IsEqualTo("ping");
		await Assert.That(atClient).IsSequenceEqualTo(atServer);
	}

	/// <summary>Waits until <paramref name="condition" /> holds, for at most <see cref="Patience" />; whether it does.</summary>
	private static async Task<bool> WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
	{
		long start = Stopwatch.GetTimestamp();
		while (!condition())
		{
			if (Stopwatch.GetElapsedTime(start) > Patience)
			{
				return false;
			}

			await Task.Delay(10, cancellationToken);
		}

		return true;
	}

	private static string Text(ReadOnlySequence<byte> buffer)
	{
		return Encoding.ASCII.GetString(buffer);
	}

	private static bool CanceledBy(Exception? error, CancellationToken token)
	{
		return error is OperationCanceledException canceled && canceled.CancellationToken == token;
	}

	/// <summary>A client and a server <see cref="TlsPipe" /> over a pair of <see cref="MemoryDuplexPipe" />, which disposes them and their configurations.</summary>
	private sealed class Connection : IAsyncDisposable
	{
		private readonly TlsConfigurationBase _clientConfiguration;
		private readonly TlsConfigurationBase _serverConfiguration;

		public Connection(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, int segmentLength, ArrayPool<byte>? pool, TimeProvider? time, Func<IDuplexPipe, IDuplexPipe>? clientTransport, Func<IDuplexPipe, IDuplexPipe>? serverTransport)
		{
			_clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
			_serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
			(ClientTransport, ServerTransport) = MemoryDuplexPipe.CreatePair(segmentLength);
			TlsEngineOptions? options = time is null ? null : new TlsEngineOptions { TimeProvider = time };
			Client = new TlsPipe(clientTransport?.Invoke(ClientTransport) ?? ClientTransport, (TlsConfiguration)_clientConfiguration, options: options);
			Server = new TlsPipe(serverTransport?.Invoke(ServerTransport) ?? ServerTransport, (TlsConfiguration)_serverConfiguration, options: options);
			if (pool is not null)
			{
				Client.BlockPool = pool;
				Server.BlockPool = pool;
			}
		}

		public TlsPipe Client { get; }

		public TlsPipe Server { get; }

		public MemoryDuplexPipe ClientTransport { get; }

		public MemoryDuplexPipe ServerTransport { get; }

		/// <summary>Waits until all bytes flushed by <paramref name="sender" /> reached the peer's input, without reading them.</summary>
		public static async Task WaitUntilDeliveredAsync(MemoryDuplexPipe sender, CancellationToken cancellationToken)
		{
			using CancellationTokenSource timeout = Within(Patience, cancellationToken);
			while (sender.DeliveryPending)
			{
				await Task.Delay(10, timeout.Token);
			}
		}

		public async ValueTask DisposeAsync()
		{
			await Client.DisposeAsync();
			await Server.DisposeAsync();
			await ClientTransport.DisposeAsync();
			await ServerTransport.DisposeAsync();
			_clientConfiguration.Dispose();
			_serverConfiguration.Dispose();
		}
	}

	private sealed class Duplex(PipeReader input, PipeWriter output) : IDuplexPipe
	{
		public PipeReader Input => input;

		public PipeWriter Output => output;
	}

	/// <summary>A transport's input that passes all to <paramref name="inner" />, for a test's reader to change what it looks at.</summary>
	private abstract class PassingReader(PipeReader inner) : PipeReader
	{
		protected PipeReader Inner { get; } = inner;

		public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
		{
			return Inner.ReadAsync(cancellationToken);
		}

		public override bool TryRead(out ReadResult result)
		{
			return Inner.TryRead(out result);
		}

		public override void AdvanceTo(SequencePosition consumed)
		{
			AdvanceTo(consumed, consumed);
		}

		public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
		{
			Inner.AdvanceTo(consumed, examined);
		}

		public override void CancelPendingRead()
		{
			Inner.CancelPendingRead();
		}

		public override void Complete(Exception? exception = null)
		{
			Inner.Complete(exception);
		}

		public override ValueTask CompleteAsync(Exception? exception = null)
		{
			return Inner.CompleteAsync(exception);
		}
	}

	/// <summary>
	/// A transport's output that passes all to <paramref name="inner" />, for a test's writer to change what it looks at; it tells no unflushed bytes unless the writer does.
	/// </summary>
	private abstract class PassingWriter(PipeWriter inner) : PipeWriter
	{
		protected PipeWriter Inner { get; } = inner;

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			return Inner.GetMemory(sizeHint);
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			return Inner.GetSpan(sizeHint);
		}

		public override void Advance(int bytes)
		{
			Inner.Advance(bytes);
		}

		public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			return Inner.FlushAsync(cancellationToken);
		}

		public override void CancelPendingFlush()
		{
			Inner.CancelPendingFlush();
		}

		public override void Complete(Exception? exception = null)
		{
			Inner.Complete(exception);
		}

		public override ValueTask CompleteAsync(Exception? exception = null)
		{
			return Inner.CompleteAsync(exception);
		}
	}

	/// <summary>
	/// A transport's output whose flushes, once <see cref="Gate" /> armed it, wait for <see cref="Open" />, as over a peer that reads late.
	/// </summary>
	private sealed class GatedWriter(PipeWriter inner) : PassingWriter(inner)
	{
		private readonly TaskCompletionSource _open = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private volatile bool _gated;
		private volatile bool _waiting;

		public bool Waiting => _waiting;

		public void Gate()
		{
			_gated = true;
		}

		public void Open()
		{
			_open.TrySetResult();
		}

		public override async ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			if (_gated)
			{
				_waiting = true;
				await _open.Task.WaitAsync(cancellationToken);
			}

			return await Inner.FlushAsync(cancellationToken);
		}
	}

	/// <summary>
	/// A transport's input whose AdvanceTo throws, before it takes anything back, once <see cref="FailAdvance" /> armed it and its condition holds, as one whose connection breaks as it takes back what it returned.
	/// </summary>
	private sealed class AdvanceFailingReader(PipeReader inner) : PassingReader(inner)
	{
		private volatile Func<Exception?>? _failure;

		/// <summary>Has each AdvanceTo from now on throw <paramref name="failure" />, once <paramref name="condition" /> holds.</summary>
		public void FailAdvance(Func<bool> condition, Exception failure)
		{
			_failure = () => condition() ? failure : null;
		}

		public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
		{
			if (_failure?.Invoke() is { } failure)
			{
				throw failure;
			}

			Inner.AdvanceTo(consumed, examined);
		}
	}

	/// <summary>
	/// A transport's input that hands out a copy of what its inner reader returned and overwrites the copy once advanced past, as a reader that reuses its memory may, so a result's buffer looked at after AdvanceTo shows.
	/// </summary>
	private sealed class ReusingReader(PipeReader inner) : PassingReader(inner)
	{
		private ReadOnlySequence<byte> _innerBuffer;
		private byte[]? _copy;
		private int _advances;

		public int Advances => Volatile.Read(ref _advances);

		public override async ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
		{
			return Wrap(await Inner.ReadAsync(cancellationToken));
		}

		public override bool TryRead(out ReadResult result)
		{
			if (Inner.TryRead(out ReadResult innerResult))
			{
				result = Wrap(innerResult);
				return true;
			}

			result = default;
			return false;
		}

		public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
		{
			byte[] copy = _copy ?? throw new InvalidOperationException("No read to advance past.");
			ReadOnlySequence<byte> sequence = new(copy);
			Inner.AdvanceTo(_innerBuffer.GetPosition(sequence.Slice(sequence.Start, consumed).Length), _innerBuffer.GetPosition(sequence.Slice(sequence.Start, examined).Length));
			copy.AsSpan().Fill(0xEE);
			_copy = null;
			Interlocked.Increment(ref _advances);
		}

		private ReadResult Wrap(ReadResult result)
		{
			_innerBuffer = result.Buffer;
			_copy = result.Buffer.ToArray();
			return new ReadResult(new ReadOnlySequence<byte>(_copy), result.IsCanceled, result.IsCompleted);
		}
	}

	/// <summary>A transport's input that counts its reads, and tells whether the last advance that left bytes behind examined them all.</summary>
	private sealed class CountingReader(PipeReader inner) : PassingReader(inner)
	{
		private ReadOnlySequence<byte> _last;
		private int _reads;

		public int Reads => Volatile.Read(ref _reads);

		/// <summary>Whether the last advance that left bytes behind examined them all, so that the next read waits for more.</summary>
		public bool ExaminedAllThatWasLeft { get; private set; }

		public override async ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
		{
			Interlocked.Increment(ref _reads);
			ReadResult result = await Inner.ReadAsync(cancellationToken);
			_last = result.Buffer;
			return result;
		}

		public override bool TryRead(out ReadResult result)
		{
			Interlocked.Increment(ref _reads);
			if (Inner.TryRead(out result))
			{
				_last = result.Buffer;
				return true;
			}

			return false;
		}

		public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
		{
			if (!_last.Slice(consumed).IsEmpty)
			{
				ExaminedAllThatWasLeft = examined.Equals(_last.End);
			}

			Inner.AdvanceTo(consumed, examined);
		}
	}

	/// <summary>A pool that notes the largest array asked of it, and lends what <paramref name="inner" /> does.</summary>
	private sealed class SizesPool(ArrayPool<byte> inner) : ArrayPool<byte>
	{
		private int _largest;

		public int Largest => Volatile.Read(ref _largest);

		public override byte[] Rent(int minimumLength)
		{
			int largest;
			do
			{
				largest = Volatile.Read(ref _largest);
			}
			while (minimumLength > largest && Interlocked.CompareExchange(ref _largest, minimumLength, largest) != largest);

			return inner.Rent(minimumLength);
		}

		public override void Return(byte[] array, bool clearArray = false)
		{
			inner.Return(array, clearArray);
		}
	}

	/// <summary>
	/// A transport's output that runs the tests' actions around its calls, and reports its flushes as completed or canceled, as a flush of the transport's that someone else canceled is.
	/// </summary>
	private sealed class HookedWriter(PipeWriter inner) : PassingWriter(inner)
	{
		private int _canceledFlushes;
		private int _flushes;

		/// <summary>Runs after the inner flush completes and before the caller resumes.</summary>
		public Action? AfterFlush { get; set; }

		/// <summary>Runs after the inner writer accepts the advanced bytes.</summary>
		public Action? AfterAdvance { get; set; }

		/// <summary>Runs before Advance commits bytes to the inner writer; what it throws, Advance throws, and the inner writer takes nothing.</summary>
		public Action? BeforeAdvance { get; set; }

		/// <summary>Runs before GetSpan obtains memory from the inner writer, as a writer that checks a token of its own there would; what it throws, GetSpan throws.</summary>
		public Action? BeforeGetSpan { get; set; }

		/// <summary>The flushes that flushed the inner writer.</summary>
		public int Flushes => Volatile.Read(ref _flushes);

		/// <summary>Whether the flushes report IsCompleted once they flushed the inner writer, as those of a transport whose reader completed do.</summary>
		public bool ReportsCompleted { get; set; }

		/// <summary>Reports the next <paramref name="count" /> flushes as canceled after the inner writer sends their bytes.</summary>
		public void CancelFlushes(int count)
		{
			Volatile.Write(ref _canceledFlushes, count);
		}

		/// <summary>As the inner writer says, which holds nothing once it flushed, as a Pipe does: a flush that this ends as canceled took all the same.</summary>
		public override bool CanGetUnflushedBytes => Inner.CanGetUnflushedBytes;

		public override long UnflushedBytes => Inner.UnflushedBytes;

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			BeforeGetSpan?.Invoke();
			return Inner.GetMemory(sizeHint);
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			BeforeGetSpan?.Invoke();
			return Inner.GetSpan(sizeHint);
		}

		public override void Advance(int bytes)
		{
			BeforeAdvance?.Invoke();
			Inner.Advance(bytes);
			AfterAdvance?.Invoke();
		}

		public override async ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			FlushResult result = await Inner.FlushAsync(cancellationToken);
			Interlocked.Increment(ref _flushes);
			AfterFlush?.Invoke();
			bool canceled = Volatile.Read(ref _canceledFlushes) > 0 && Interlocked.Decrement(ref _canceledFlushes) >= 0;
			return new FlushResult(canceled || result.IsCanceled, result.IsCompleted || ReportsCompleted);
		}
	}

	/// <summary>Validates with another validator once the test lets it go on, and tells when a validation starts.</summary>
	private sealed class HeldValidator(ICertificateValidator inner) : ICertificateValidator
	{
		public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			Started.TrySetResult();
			await Release.Task.WaitAsync(cancellationToken);
			return await inner.ValidateAsync(context, cancellationToken);
		}
	}

	/// <summary>A transport's input that completes its inner reader and then throws <paramref name="failure" />, as one whose connection fails to close.</summary>
	private sealed class FailingCompletionReader(PipeReader inner, Exception failure) : PassingReader(inner)
	{
		public override void Complete(Exception? exception = null)
		{
			Inner.Complete(exception);
			throw failure;
		}

		public override async ValueTask CompleteAsync(Exception? exception = null)
		{
			await Inner.CompleteAsync(exception);
			throw failure;
		}
	}

	/// <summary>
	/// A transport's output that records what it was completed with and how many times, and reports its unflushed bytes as its inner writer does, or fails to once <see cref="UnflushedBytesFailure" /> is set.
	/// </summary>
	private sealed class CompletionRecordingWriter(PipeWriter inner) : PassingWriter(inner)
	{
		private Exception? _completedWith;
		private int _completions;

		/// <summary>The exception that the output was completed with; null while it was not, or was without one.</summary>
		public Exception? CompletedWith => Volatile.Read(ref _completedWith);

		public int Completions => Volatile.Read(ref _completions);

		/// <summary>What <see cref="UnflushedBytes" /> throws, as a writer whose connection fails as it is asked; null to tell what the inner writer holds.</summary>
		public Exception? UnflushedBytesFailure { get; set; }

		public override bool CanGetUnflushedBytes => Inner.CanGetUnflushedBytes;

		public override long UnflushedBytes => UnflushedBytesFailure is { } failure ? throw failure : Inner.UnflushedBytes;

		public override void Complete(Exception? exception = null)
		{
			Volatile.Write(ref _completedWith, exception);
			Interlocked.Increment(ref _completions);
			Inner.Complete(exception);
		}

		public override ValueTask CompleteAsync(Exception? exception = null)
		{
			Volatile.Write(ref _completedWith, exception);
			Interlocked.Increment(ref _completions);
			return Inner.CompleteAsync(exception);
		}
	}

	/// <summary>A transport's output that completes its inner writer and then throws <paramref name="failure" />, as one whose connection fails to close.</summary>
	private sealed class FailingCompletionWriter(PipeWriter inner, Exception failure) : PassingWriter(inner)
	{
		public override void Complete(Exception? exception = null)
		{
			Inner.Complete(exception);
			throw failure;
		}

		public override async ValueTask CompleteAsync(Exception? exception = null)
		{
			await Inner.CompleteAsync(exception);
			throw failure;
		}
	}
}
