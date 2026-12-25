using Bogo;
using System.Diagnostics;
using System.Text;

namespace Interop;

/// <summary>A peer's command-line tool with redirected stdin, stdout and stderr, which disposing kills with every process it started.</summary>
/// <remarks>
/// Latin-1 maps each output byte to one character for matching.
/// A <see cref="ProcessBoundary" /> can group descendants for cleanup using a Windows job or a Unix process group.
/// </remarks>
internal sealed class PeerProcess : IAsyncDisposable
{
	private readonly Process _process;

	private readonly ProcessBoundary? _boundary;

	private readonly StringBuilder _output = new();

	private readonly StringBuilder _errors = new();

	private readonly Lock _gate = new();

	private readonly Task _readers;

	private readonly TaskCompletionSource _exited = new(TaskCreationOptions.RunContinuationsAsynchronously);

	private TaskCompletionSource _changed = new(TaskCreationOptions.RunContinuationsAsynchronously);

	private PeerProcess(PeerLaunch launch)
	{
		Launch = launch;
		ProcessStartInfo start = new(launch.Program, launch.Arguments)
		{
			RedirectStandardInput = true,
			RedirectStandardOutput = true,
			RedirectStandardError = true,
			StandardInputEncoding = new UTF8Encoding(false),
			WorkingDirectory = launch.WorkingDirectory
		};
		start.Environment["LC_ALL"] = "C";
		_process = new Process { StartInfo = start, EnableRaisingEvents = true };
		_process.Exited += (_, _) =>
		{
			ExitCode = _process.ExitCode;
			_exited.TrySetResult();
			Signal();
		};
		_boundary = ProcessBoundary.TryCreate();
		if (_boundary is null)
		{
			if (!_process.Start())
			{
				throw new InvalidOperationException($"{launch.Program} did not start.");
			}
		}
		else
		{
			_ = _boundary.Start(_process);
		}

		_process.StandardInput.AutoFlush = true;
		_readers = Task.WhenAll(PumpAsync(_process.StandardOutput.BaseStream, _output), PumpAsync(_process.StandardError.BaseStream, _errors));
	}

	public PeerLaunch Launch { get; }

	public bool HasExited => _exited.Task.IsCompleted;

	/// <summary>Exit code captured by the process exit handler, or null until it runs.</summary>
	public int? ExitCode { get; private set; }

	/// <summary>Captured stdout with carriage returns and read-block status lines removed.</summary>
	public string Output
	{
		get
		{
			lock (_gate)
			{
				return Normalize(_output.ToString());
			}
		}
	}

	public string Errors
	{
		get
		{
			lock (_gate)
			{
				return Normalize(_errors.ToString());
			}
		}
	}

	public string CommandLine => $"{Launch.Program} {string.Join(' ', Launch.Arguments.Select(static argument => argument.Contains(' ') ? $"\"{argument}\"" : argument))}";

	public static PeerProcess Start(PeerLaunch launch)
	{
		return new PeerProcess(launch);
	}

	/// <summary>Waits for <paramref name="condition" /> to match the peer's stdout and stderr.</summary>
	/// <exception cref="InteropException">The peer exits or the timeout expires before the condition matches.</exception>
	public async Task WaitForAsync(Func<string, string, bool> condition, string what, TimeSpan timeout, CancellationToken cancellationToken)
	{
		using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		deadline.CancelAfter(timeout);
		while (true)
		{
			Task changed;
			lock (_gate)
			{
				changed = _changed.Task;
			}

			if (condition(Output, Errors))
			{
				return;
			}

			if (HasExited)
			{
				// The last output may still be in the pipes.
				await ReadersEndedAsync(TimeSpan.FromSeconds(2));
				if (condition(Output, Errors))
				{
					return;
				}

				throw new InteropException($"The peer exited with {ExitCode} before {what}.");
			}

			try
			{
				await changed.WaitAsync(deadline.Token);
			}
			catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
			{
				throw new InteropException($"Timed out after {timeout.TotalSeconds:0.#} s waiting for {what}.");
			}
		}
	}

	/// <summary>Writes to the peer's stdin; a write that the peer does not take within <paramref name="timeout" /> fails the case.</summary>
	public async Task WriteAsync(string text, TimeSpan timeout, CancellationToken cancellationToken)
	{
		byte[] bytes = Encoding.ASCII.GetBytes(text);
		Stream input = _process.StandardInput.BaseStream;
		Task write = Task.Run(async () =>
		{
			await input.WriteAsync(bytes, CancellationToken.None);
			await input.FlushAsync(CancellationToken.None);
		}, CancellationToken.None);
		try
		{
			await write.WaitAsync(timeout, cancellationToken);
		}
		catch (TimeoutException)
		{
			throw new InteropException($"The peer did not take {bytes.Length} bytes on its stdin within {timeout.TotalSeconds:0.#} s.");
		}
		catch (IOException exception)
		{
			throw new InteropException($"The peer's stdin closed: {exception.Message}");
		}
	}

	public void CloseInput()
	{
		try
		{
			_process.StandardInput.Close();
		}
		catch (IOException)
		{
			// The peer can close its end of the pipe first.
		}
	}

	/// <summary>Returns the exit code, or null if the timeout expires.</summary>
	public async Task<int?> WaitForExitAsync(TimeSpan timeout, CancellationToken cancellationToken)
	{
		try
		{
			await _exited.Task.WaitAsync(timeout, cancellationToken);
		}
		catch (TimeoutException)
		{
			return null;
		}

		await ReadersEndedAsync(TimeSpan.FromSeconds(2));
		return ExitCode;
	}

	/// <summary>Kills the peer, with every process it started, and reads the rest of its output.</summary>
	public async Task KillAsync()
	{
		try
		{
			if (!HasExited)
			{
				_process.Kill(entireProcessTree: true);
			}
		}
		catch (InvalidOperationException)
		{
			// The peer exited between the status check and the kill request.
		}

		_boundary?.Dispose();
		await ReadersEndedAsync(TimeSpan.FromSeconds(5));
	}

	public async ValueTask DisposeAsync()
	{
		await KillAsync();
		_process.Dispose();
	}

	private static string Normalize(string text)
	{
		return text.Replace("\r", "", StringComparison.Ordinal)
			.Replace("read R BLOCK\n", "", StringComparison.Ordinal)
			.Replace("Read BLOCK\n", "", StringComparison.Ordinal);
	}

	private async Task ReadersEndedAsync(TimeSpan timeout)
	{
		try
		{
			await _readers.WaitAsync(timeout);
		}
		catch (TimeoutException)
		{
			// Descendants can keep redirected pipes open after the peer exits.
		}
	}

	/// <remarks>A StreamReader that fills its buffer reads on before it returns, which holds back what it read until the peer prints more.</remarks>
	private async Task PumpAsync(Stream stream, StringBuilder text)
	{
		byte[] buffer = new byte[16 * 1024];
		try
		{
			int read;
			while ((read = await stream.ReadAsync(buffer)) > 0)
			{
				lock (_gate)
				{
					text.Append(Encoding.Latin1.GetString(buffer, 0, read));
				}

				Signal();
			}
		}
		catch (Exception exception) when (exception is IOException or ObjectDisposedException)
		{
			// Process termination can close the pipe during a read.
		}
	}

	private void Signal()
	{
		TaskCompletionSource changed;
		lock (_gate)
		{
			changed = _changed;
			_changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		}

		changed.TrySetResult();
	}
}

/// <summary>How to start a peer's tool, and the file that the tool logs its handshakes to, if any.</summary>
internal sealed record PeerLaunch(string Program, IReadOnlyList<string> Arguments, string WorkingDirectory, string? LogFile = null);

internal sealed class InteropException(string message) : Exception(message);
