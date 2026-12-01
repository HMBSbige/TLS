using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;

namespace Tls.BogoShim;

/// <summary>Frames DTLS datagrams over TCP using the protocol in ssl/test/runner/packet_adapter.go.</summary>
/// <remarks>Each frame starts with a one-byte opcode and encodes integers in big-endian order.</remarks>
internal sealed class PacketAdapter : RunnerConnection
{
	/// <summary>Datagram payload prefixed by its 32-bit length in bytes.</summary>
	public const byte OpcodePacket = (byte)'P';

	/// <summary>Runner only: a simulated read timeout of a 64-bit number of nanoseconds, which the shim acknowledges first.</summary>
	public const byte OpcodeTimeout = (byte)'T';

	/// <summary>Shim only: separates what the shim sent before a timeout from what it sends after.</summary>
	public const byte OpcodeTimeoutAck = (byte)'t';

	/// <summary>Runner only: a new MTU in bytes, as a 32-bit integer.</summary>
	public const byte OpcodeMtu = (byte)'M';

	/// <summary>Runner only: the timeout that the shim must report now, in 64-bit nanoseconds, with all bits set for none.</summary>
	public const byte OpcodeExpectNextTimeout = (byte)'E';

	/// <summary>Runner only: a new initial retransmission timeout in 32-bit milliseconds.</summary>
	public const byte OpcodeUpdateTimeout = (byte)'U';

	private readonly BufferedStream _input;

	public PacketAdapter(Socket socket) : base(socket)
	{
		_input = new BufferedStream(Stream);
	}

	/// <summary>The next frame, or null once the runner closed or reset the connection or cut a frame short.</summary>
	/// <exception cref="ShimException">The opcode is unknown, so the frame's length is too.</exception>
	public Frame? ReadFrame()
	{
		try
		{
			int opcode = _input.ReadByte();
			if (opcode >= 0)
			{
				byte[] body = new byte[opcode switch
				{
					OpcodePacket => checked((int)ReadUInt32()),
					OpcodeTimeout or OpcodeExpectNextTimeout => sizeof(ulong),
					OpcodeMtu or OpcodeUpdateTimeout => sizeof(uint),
					_ => throw new ShimException($"Unknown opcode {opcode}.")
				}];
				_input.ReadExactly(body);
				return new Frame((byte)opcode, body);
			}
		}
		catch (Exception exception) when (exception is IOException or EndOfStreamException)
		{
			// A reset or a truncated frame ends the connection as a close does.
		}

		MarkClosed();
		return null;
	}

	public void WritePacket(ReadOnlySpan<byte> datagram)
	{
		int length = 5 + datagram.Length;
		byte[] frame = ArrayPool<byte>.Shared.Rent(length);
		frame[0] = OpcodePacket;
		BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(1), (uint)datagram.Length);
		datagram.CopyTo(frame.AsSpan(5));
		Write(frame.AsSpan(0, length));
		ArrayPool<byte>.Shared.Return(frame);
	}

	public void WriteTimeoutAck()
	{
		Write([OpcodeTimeoutAck]);
	}

	private uint ReadUInt32()
	{
		Span<byte> value = stackalloc byte[sizeof(uint)];
		_input.ReadExactly(value);
		return BinaryPrimitives.ReadUInt32BigEndian(value);
	}

	public override void Dispose()
	{
		_input.Dispose();
		base.Dispose();
	}

	public readonly record struct Frame(byte Opcode, byte[] Body);
}
