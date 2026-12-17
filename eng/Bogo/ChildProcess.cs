using System.Diagnostics;
using System.Text;

namespace Bogo;

/// <remarks>
/// A program is waited for until it exits, not until its output ends, as a process that it left running, such as a hung shim, keeps the output open.
/// The output is then read for <see cref="OutputTimeout" /> at most, so that no such process holds up a run.
/// The exception of a program that fails ends with the end of its stderr, as an exit code alone tells little.
/// </remarks>
internal static class ChildProcess
{
	/// <summary>How long the output of a program may go on after it exits.</summary>
	public static readonly TimeSpan OutputTimeout = TimeSpan.FromSeconds(10);

	/// <summary>The most lines of the end of a program's stderr that the exception of a failed run carries.</summary>
	internal const int ErrorTailLines = 20;

	/// <summary>The most characters of the end of a program's stderr that the exception of a failed run carries.</summary>
	internal const int ErrorTailLength = 4096;

	/// <summary>Runs a program with this console's stdout and relays its stderr to the console as it comes.</summary>
	/// <exception cref="InvalidOperationException">The program exits with a nonzero status.</exception>
	public static async Task RunAsync(string program, IEnumerable<string> arguments, string? workingDirectory = null, CancellationToken cancellationToken = default)
	{
		ProcessStartInfo start = Start(program, arguments, workingDirectory);
		start.RedirectStandardError = true;
		using Process process = new() { StartInfo = start };
		Task exited = StartWatched(process, program);
		ErrorTail errors = ErrorTail.Relay(process.StandardError, Console.Error);
		await WaitAsync(process, exited, cancellationToken);
		await errors.WaitForEndAsync(program, OutputTimeout);
		if (process.ExitCode is not 0)
		{
			throw new InvalidOperationException(errors.Describe($"{CommandLine(start)} exited with {process.ExitCode}."));
		}
	}

	/// <summary>Runs a program and returns its stdout without trailing white space; its stderr is relayed to the console as it comes.</summary>
	/// <exception cref="InvalidOperationException">The program exits with a nonzero status or stdout stays open past <see cref="OutputTimeout" /> after exit.</exception>
	public static async Task<string> ReadAsync(string program, IEnumerable<string> arguments, string? workingDirectory = null, CancellationToken cancellationToken = default)
	{
		ProcessStartInfo start = Start(program, arguments, workingDirectory);
		start.RedirectStandardOutput = true;
		start.RedirectStandardError = true;
		using Process process = new() { StartInfo = start };
		Task exited = StartWatched(process, program);
		ErrorTail errors = ErrorTail.Relay(process.StandardError, Console.Error);
		Task<string> output = process.StandardOutput.ReadToEndAsync(cancellationToken);
		await WaitAsync(process, exited, cancellationToken);
		string text;
		try
		{
			text = await output.WaitAsync(OutputTimeout, cancellationToken);
		}
		catch (TimeoutException)
		{
			// A descendant holding stdout open can also keep the stderr relay alive.
			errors.Stop();
			throw new InvalidOperationException($"The output of {CommandLine(start)} did not end within {OutputTimeout.TotalSeconds:0} s after it exited, as a process that it left running holds it.");
		}

		await errors.WaitForEndAsync(program, OutputTimeout);
		return process.ExitCode is 0 ? text.TrimEnd() : throw new InvalidOperationException(errors.Describe($"{CommandLine(start)} exited with {process.ExitCode}."));
	}

	/// <summary>
	/// Runs a program in a <see cref="ProcessBoundary" />, when the system allows one, with its stdout and stderr in a log file, whatever it exits with.
	/// <paramref name="environment" /> changes the environment that the program inherits; null leaves it as it is.
	/// </summary>
	public static Task RunLoggedAsync(string program, IEnumerable<string> arguments, string workingDirectory, string logFile, Action<IDictionary<string, string?>>? environment, CancellationToken cancellationToken)
	{
		return RunLoggedAsync(program, arguments, workingDirectory, logFile, environment, OutputTimeout, cancellationToken);
	}

	/// <summary>
	/// Once the program exits or the wait ends, disposing the boundary ends what the program left running, which can hold its output open; the output is then read for <paramref name="outputTimeout" /> at most.
	/// Tests use <paramref name="beforeAssignment" /> to pause between process creation and boundary assignment.
	/// </summary>
	internal static async Task RunLoggedAsync(string program, IEnumerable<string> arguments, string workingDirectory, string logFile, Action<IDictionary<string, string?>>? environment, TimeSpan outputTimeout, CancellationToken cancellationToken, Action? beforeAssignment = null)
	{
		ProcessStartInfo start = Start(program, arguments, workingDirectory);
		start.RedirectStandardOutput = true;
		start.RedirectStandardError = true;
		environment?.Invoke(start.Environment);

		using ProcessBoundary? boundary = ProcessBoundary.TryCreate();
		using LineLog log = new(logFile);
		using Process process = new() { StartInfo = start };
		TaskCompletionSource outputEnded = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource errorEnded = new(TaskCreationOptions.RunContinuationsAsynchronously);
		process.OutputDataReceived += (_, line) => log.Append(line.Data, outputEnded);
		process.ErrorDataReceived += (_, line) => log.Append(line.Data, errorEnded);
		Task exited;
		if (boundary is null)
		{
			exited = StartWatched(process, program);
		}
		else
		{
			exited = Watch(process);
			if (!boundary.Start(process, beforeAssignment))
			{
				await Console.Error.WriteLineAsync($"Could not put {Path.GetFileName(program)} in a job; if it crashes, end the shims that it leaves suspended.");
			}
		}

		process.BeginOutputReadLine();
		process.BeginErrorReadLine();
		try
		{
			await WaitAsync(process, exited, cancellationToken);
		}
		finally
		{
			boundary?.Dispose();
			try
			{
				await Task.WhenAll(outputEnded.Task, errorEnded.Task).WaitAsync(outputTimeout, CancellationToken.None);
			}
			catch (TimeoutException)
			{
				await Console.Error.WriteLineAsync($"The output of {Path.GetFileName(program)} did not end within {outputTimeout.TotalSeconds:0} s after it exited, as a process that it left running holds it; the log ends there.");
				process.CancelOutputRead();
				process.CancelErrorRead();
			}

			log.Close();
		}
	}

	private static Task StartWatched(Process process, string program)
	{
		Task exited = Watch(process);
		if (!process.Start())
		{
			throw new InvalidOperationException($"{program} did not start.");
		}

		return exited;
	}

	/// <summary>
	/// Returns a task that completes once a process that is yet to start exits, whether or not its output has ended, which <see cref="Process.WaitForExitAsync" /> also waits for when the output is read asynchronously.
	/// </summary>
	private static Task Watch(Process process)
	{
		TaskCompletionSource exited = new(TaskCreationOptions.RunContinuationsAsynchronously);
		process.EnableRaisingEvents = true;
		process.Exited += (_, _) => exited.TrySetResult();
		return exited.Task;
	}

	/// <summary>Waits for the process to exit; a cancellation ends it with the processes it started.</summary>
	private static async Task WaitAsync(Process process, Task exited, CancellationToken cancellationToken)
	{
		try
		{
			await exited.WaitAsync(cancellationToken);
		}
		catch (OperationCanceledException)
		{
			process.Kill(entireProcessTree: true);
			throw;
		}
	}

	private static ProcessStartInfo Start(string program, IEnumerable<string> arguments, string? workingDirectory)
	{
		ProcessStartInfo start = new(program, arguments) { UseShellExecute = false };
		if (workingDirectory is not null)
		{
			start.WorkingDirectory = workingDirectory;
		}

		return start;
	}

	private static string CommandLine(ProcessStartInfo start)
	{
		return $"{start.FileName} {string.Join(' ', start.ArgumentList)}";
	}

	/// <summary>The log of a program's two output streams, which takes no line once closed, as a reader given up on can still deliver one.</summary>
	private sealed class LineLog(string path) : IDisposable
	{
		private readonly Lock _gate = new();
		private readonly StreamWriter _writer = new(path);
		private bool _closed;

		/// <summary>Writes a line, or for the null that ends a stream, completes <paramref name="ended" />.</summary>
		public void Append(string? line, TaskCompletionSource ended)
		{
			if (line is null)
			{
				ended.TrySetResult();
				return;
			}

			lock (_gate)
			{
				if (!_closed)
				{
					_writer.WriteLine(line);
				}
			}
		}

		public void Close()
		{
			lock (_gate)
			{
				if (!_closed)
				{
					_closed = true;
					_writer.Dispose();
				}
			}
		}

		public void Dispose()
		{
			Close();
		}
	}

	/// <summary>
	/// A program's stderr, relayed to a console as it comes until it ends or the relay stops, of which the last <see cref="ErrorTailLength" /> characters are kept for <see cref="Describe" />.
	/// </summary>
	internal sealed class ErrorTail
	{
		/// <summary>Guards what the relay keeps and whether it stopped, and is held across each console write, so that none comes once it stopped.</summary>
		private readonly Lock _gate = new();

		private readonly StringBuilder _end = new(ErrorTailLength);

		private readonly CancellationTokenSource _stopping = new();

		private readonly TextReader _errors;

		/// <summary>Whether characters that came before <see cref="_end" /> were let go.</summary>
		private bool _cut;

		private bool _stopped;

		/// <summary>What the read failed with before the relay stopped.</summary>
		private Exception? _failure;

		private int _closed;

		private ErrorTail(TextReader errors, TextWriter console)
		{
			this._errors = errors;
			Completion = RelayAsync(console);
		}

		/// <summary>Completes successfully once the relay ends, even if the last read fails after the wait timed out.</summary>
		internal Task Completion { get; }

		/// <summary>Relays what <paramref name="errors" /> reads to <paramref name="console" /> until it ends, and disposes it then.</summary>
		public static ErrorTail Relay(TextReader errors, TextWriter console)
		{
			return new ErrorTail(errors, console);
		}

		/// <summary>
		/// Waits for the stderr to end for <paramref name="timeout" /> at most, as a process that the program left running can hold it, and stops the relay if it does not end.
		/// A failed read is written to the console rather than thrown, so that the exception of a program that fails is still its own.
		/// </summary>
		public async Task WaitForEndAsync(string program, TimeSpan timeout)
		{
			try
			{
				await Completion.WaitAsync(timeout);
			}
			catch (TimeoutException)
			{
				Stop();
				await Console.Error.WriteLineAsync($"The stderr of {Path.GetFileName(program)} did not end within {timeout.TotalSeconds:0} s after it exited, as a process that it left running holds it; its relay stops there.");
				return;
			}

			Exception? failed;
			lock (_gate)
			{
				failed = _failure;
			}

			if (failed is not null)
			{
				await Console.Error.WriteLineAsync($"The stderr of {Path.GetFileName(program)} could not be relayed to its end: {failed.Message}");
			}
		}

		/// <summary>
		/// Stops the relay, which then writes and keeps nothing more, cancels its read and closes its reader, so that what a process that the program left running writes later reaches the console of no later run.
		/// </summary>
		/// <remarks>A read that heeds neither the cancellation nor the close goes on until the process writes or ends; the relay then ends without relaying it.</remarks>
		public void Stop()
		{
			lock (_gate)
			{
				if (_stopped)
				{
					return;
				}

				_stopped = true;
			}

			try
			{
				_stopping.Cancel();
			}
			catch (AggregateException)
			{
				// Reader disposal still runs if a cancellation callback throws.
			}

			Close();
		}

		/// <summary>The message, followed by the last <see cref="ErrorTailLines" /> lines of the stderr kept, when it has more than white space.</summary>
		public string Describe(string message)
		{
			string text;
			bool shortened;
			lock (_gate)
			{
				text = _end.ToString();
				shortened = _cut;
			}

			string[] lines = text.TrimEnd().ReplaceLineEndings("\n").Split('\n');
			if (lines is [""])
			{
				return message;
			}

			int first = Math.Max(0, lines.Length - ErrorTailLines);
			shortened |= first > 0;
			return $"{message} {(shortened ? "The end of its stderr" : "Its stderr")}:{Environment.NewLine}{string.Join(Environment.NewLine, lines.AsSpan(first))}";
		}

		/// <summary>Relays the stderr until it ends or the relay stops, then disposes the reader; the task never faults, as no one may be left to observe it.</summary>
		private async Task RelayAsync(TextWriter console)
		{
			try
			{
				char[] buffer = new char[1024];
				int read;
				while ((read = await _errors.ReadAsync(buffer, _stopping.Token)) > 0 && Relay(console, buffer.AsSpan(0, read)))
				{
				}
			}
			catch (Exception exception)
			{
				// Once the relay stopped, the read ends with the cancellation or the close; before, it is a failure.
				lock (_gate)
				{
					if (!_stopped)
					{
						_failure = exception;
					}
				}
			}
			finally
			{
				Close();
			}
		}

		/// <returns>False once the relay stopped.</returns>
		private bool Relay(TextWriter console, ReadOnlySpan<char> chunk)
		{
			lock (_gate)
			{
				if (_stopped)
				{
					return false;
				}

				console.Write(chunk);
				Keep(chunk);
				return true;
			}
		}

		/// <summary>Requires the relay lock.</summary>
		private void Keep(ReadOnlySpan<char> chunk)
		{
			int over = _end.Length + chunk.Length - ErrorTailLength;
			if (over > 0)
			{
				_cut = true;
				int dropped = Math.Min(over, _end.Length);
				_end.Remove(0, dropped);
				chunk = chunk.Slice(over - dropped);
			}

			_end.Append(chunk);
		}

		/// <summary>Disposes the reader once, from the relay or the stop, whichever comes first, whatever its disposal throws.</summary>
		private void Close()
		{
			if (Interlocked.Exchange(ref _closed, 1) is not 0)
			{
				return;
			}

			try
			{
				_errors.Dispose();
			}
			catch (Exception)
			{
				// The reader holds nothing that the run waits for.
			}
		}
	}
}
