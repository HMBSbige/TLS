using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Bogo.Tests;

public class ChildProcessTests
{
	[Test]
	[Timeout(30_000)]
	public async Task RunLogged_ClosesTheJobOnceTheProgramExits_WhichEndsWhatItLeftRunningWithItsOutput(CancellationToken cancellationToken)
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("Only Windows puts the program in a job.");
			return;
		}

		string log = Path.GetTempFileName();
		try
		{
			// The program starts the ping after a second, as a runner starts a shim once it has run a while, where the next test has it start at once.
			// The ping holds the output for a minute and the output timeout outlasts the test's, so only the job's end of the ping ends the wait in time.
			await ChildProcess.RunLoggedAsync("cmd.exe", ["/d", "/c", "ping -n 2 127.0.0.1 >nul & start /b ping -n 60 127.0.0.1 & echo exits"], Path.GetTempPath(), log, null, TimeSpan.FromMinutes(5), cancellationToken);

			await Assert.That(await File.ReadAllLinesAsync(log, cancellationToken)).Contains("exits");
		}
		finally
		{
			File.Delete(log);
		}
	}

	[Test]
	[Timeout(30_000)]
	public async Task RunLogged_PutsTheProgramInTheJobBeforeItRuns_SoThatClosingTheJobEndsWhatItStartsAtOnce(CancellationToken cancellationToken)
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("Only Windows puts the program in a job.");
			return;
		}

		// A copy of cmd under a name of its own, by which the test finds the process that the program starts, and no other.
		DirectoryInfo directory = Directory.CreateTempSubdirectory();
		string descendant = $"descendant-{Guid.NewGuid():N}";
		File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), Path.Combine(directory.FullName, $"{descendant}.exe"));
		string log = Path.Combine(directory.FullName, "log.txt");
		await File.WriteAllTextAsync(Path.Combine(directory.FullName, "descendant.cmd"), "@echo started\r\n@type nul > ready\r\n@ping -n 60 127.0.0.1\r\n", cancellationToken);
		await File.WriteAllTextAsync(Path.Combine(directory.FullName, "program.cmd"), $"""
			@echo off
			start /b .\{descendant}.exe /d /c .\descendant.cmd
			for /l %%i in (1,1,20) do (
			  if exist ready goto ready
			  ping -n 2 127.0.0.1 >nul
			)
			echo The descendant did not start within twenty seconds.
			exit /b 1
			:ready
			echo exits

			""".ReplaceLineEndings("\r\n"), cancellationToken);
		try
		{
			// The second before the assignment, which a busy scheduler can leave too, lets a program that runs before it is in the job start the copy outside the job.
			await ChildProcess.RunLoggedAsync("cmd.exe", ["/d", "/c", @".\program.cmd"], directory.FullName, log, null, TimeSpan.FromSeconds(1), cancellationToken, beforeAssignment: () => Thread.Sleep(TimeSpan.FromSeconds(1)));

			string[] lines = await File.ReadAllLinesAsync(log, cancellationToken);
			await Assert.That(lines).Contains("started");
			await Assert.That(lines).Contains("exits");
			foreach (Process left in Process.GetProcessesByName(descendant))
			{
				using (left)
				{
					await Assert.That(Ends(left.Id, TimeSpan.FromSeconds(5))).IsTrue();
				}
			}
		}
		finally
		{
			foreach (Process left in Process.GetProcessesByName(descendant))
			{
				using (left)
				{
					left.Kill(entireProcessTree: true);
					// Cleanup also waits when the test token has expired.
					await left.WaitForExitAsync(CancellationToken.None);
				}
			}

			directory.Delete(recursive: true);
		}
	}

	[Test]
	[Timeout(30_000)]
	public async Task RunLogged_EndsTheProcessGroupOfTheProgramOnceItExits_WhichEndsWhatItLeftRunningWithItsOutput(CancellationToken cancellationToken)
	{
		if (OperatingSystem.IsWindows())
		{
			Skip.Test("Windows puts the program in a job instead.");
			return;
		}

		string log = Path.GetTempFileName();
		int? left = null;
		try
		{
			// The sleep holds the shell's output for 30 seconds after the shell exits, as a hung shim holds the runner's, and the output timeout outlasts the test's, so only the group's end of the sleep ends the wait in time.
			await ChildProcess.RunLoggedAsync("/bin/sh", ["-c", "sleep 30 & echo $!"], Path.GetTempPath(), log, null, TimeSpan.FromMinutes(5), cancellationToken);
			left = int.Parse((await File.ReadAllLinesAsync(log, cancellationToken)).Single(), CultureInfo.InvariantCulture);

			await Assert.That(Ends(left.Value, TimeSpan.FromSeconds(5))).IsTrue();
		}
		finally
		{
			Kill(left);
			File.Delete(log);
		}
	}

	[Test]
	[Timeout(30_000)]
	public async Task RunLogged_WaitsForTheOutputThatAProcessOutsideTheGroupHoldsNoLongerThanItsTimeout(CancellationToken cancellationToken)
	{
		if (OperatingSystem.IsWindows())
		{
			Skip.Test("Windows puts the program in a job instead.");
			return;
		}

		DirectoryInfo directory = Directory.CreateTempSubdirectory();
		string log = Path.Combine(directory.FullName, "log.txt");
		int? left = null;
		try
		{
			// The sleep leaves the group for a session of its own, which the group's end does not reach, and creates left, which the shell waits for ten seconds at most; the sleep then holds the output for 30 seconds.
			const string script = """
				perl -MPOSIX -e 'POSIX::setsid() or die; open(my $left, ">", "left") or die; close($left); exec @ARGV' sleep 30 &
				echo $!
				i=0
				while [ ! -e left ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
				""";
			await ChildProcess.RunLoggedAsync("/bin/sh", ["-c", script], directory.FullName, log, null, TimeSpan.FromSeconds(1), cancellationToken);
			left = int.Parse((await File.ReadAllLinesAsync(log, cancellationToken)).Single(), CultureInfo.InvariantCulture);

			await Assert.That(Ends(left.Value, TimeSpan.Zero)).IsFalse();
		}
		finally
		{
			Kill(left);
			directory.Delete(recursive: true);
		}
	}

	// The commands below build the lines they write from a number, so that the command text in the exception cannot satisfy the assertions.

	[Test]
	[Timeout(30_000)]
	public async Task Run_OfAProgramThatFails_ThrowsWithTheLastLinesOfItsStderr(CancellationToken cancellationToken)
	{
		(string program, string[] arguments) = Shell("(for /l %i in (1,1,30) do @echo line-%i-end 1>&2) & exit /b 3", """i=1; while [ "$i" -le 30 ]; do echo "line-$i-end" >&2; i=$((i + 1)); done; exit 3""");

		InvalidOperationException? failure = await Assert.That(() => ChildProcess.RunAsync(program, arguments, Path.GetTempPath(), cancellationToken)).ThrowsExactly<InvalidOperationException>();

		await Assert.That(failure?.Message).Contains("exited with 3");
		await Assert.That(failure?.Message).Contains("line-11-end");
		await Assert.That(failure?.Message).Contains("line-30-end");
		await Assert.That(failure?.Message).DoesNotContain("line-10-end");
	}

	[Test]
	[Timeout(30_000)]
	public async Task Read_OfAProgramThatFails_ThrowsWithItsStderr_AndWithoutItsStdout(CancellationToken cancellationToken)
	{
		(string program, string[] arguments) = Shell("(for /l %i in (5,1,5) do @echo out-%i-text) & (for /l %i in (7,1,7) do @echo err-%i-text 1>&2) & exit /b 3", """i=5; echo "out-$i-text"; i=7; echo "err-$i-text" >&2; exit 3""");

		InvalidOperationException? failure = await Assert.That(async () => await ChildProcess.ReadAsync(program, arguments, Path.GetTempPath(), cancellationToken)).ThrowsExactly<InvalidOperationException>();

		await Assert.That(failure?.Message).Contains("exited with 3");
		await Assert.That(failure?.Message).Contains("err-7-text");
		await Assert.That(failure?.Message).DoesNotContain("out-5-text");
	}

	[Test]
	[Timeout(30_000)]
	public async Task Read_OfAProgramThatSucceeds_ReturnsItsStdoutAlone(CancellationToken cancellationToken)
	{
		(string program, string[] arguments) = Shell("(for /l %i in (5,1,5) do @echo out-%i-text) & (for /l %i in (7,1,7) do @echo err-%i-text 1>&2)", """i=5; echo "out-$i-text"; i=7; echo "err-$i-text" >&2""");

		await Assert.That(await ChildProcess.ReadAsync(program, arguments, Path.GetTempPath(), cancellationToken)).IsEqualTo("out-5-text");
	}

	[Test]
	public async Task ErrorTail_RelaysTheStderrAsItIs_AndKeepsItsLastCharactersForTheMessage()
	{
		const string last = "\nthe last line, without an end";
		string text = new string('x', 2 * ChildProcess.ErrorTailLength) + last;
		using StringWriter console = new();

		ChildProcess.ErrorTail errors = ChildProcess.ErrorTail.Relay(new StringReader(text), console);
		await errors.WaitForEndAsync("program", ChildProcess.OutputTimeout);
		string message = errors.Describe("It failed.");

		await Assert.That(console.ToString()).IsEqualTo(text);
		await Assert.That(message).StartsWith("It failed.");
		await Assert.That(message).EndsWith(Environment.NewLine + "the last line, without an end");
		await Assert.That(message.AsSpan().Count('x')).IsEqualTo(ChildProcess.ErrorTailLength - last.Length);
	}

	[Test]
	public async Task ErrorTail_OfAStderrOfWhiteSpaceAlone_LeavesTheMessageAsItIs()
	{
		using StringWriter console = new();

		ChildProcess.ErrorTail errors = ChildProcess.ErrorTail.Relay(new StringReader(" \r\n"), console);
		await errors.WaitForEndAsync("program", ChildProcess.OutputTimeout);

		await Assert.That(errors.Describe("It failed.")).IsEqualTo("It failed.");
	}

	/// <summary>Which signal can end a pending read from <see cref="StubbornReader" />.</summary>
	public enum Heeds
	{
		Neither,

		TheToken,

		TheClose,
	}

	[Test]
	[Arguments(Heeds.TheToken)]
	[Arguments(Heeds.TheClose)]
	[Timeout(30_000)]
	public async Task ErrorTail_OfAStderrThatStaysOpenPastTheTimeout_EndsTheReadThatWaitsThere_AndDescribesWhatCameBefore(Heeds heeds, CancellationToken cancellationToken)
	{
		using StubbornReader stderr = new(heeds);
		using StringWriter console = new();

		ChildProcess.ErrorTail errors = ChildProcess.ErrorTail.Relay(stderr, console);
		await stderr.Waiting.WaitAsync(cancellationToken);
		await errors.WaitForEndAsync("program", TimeSpan.Zero);
		// The stop ends the waiting read through what the reader heeds; otherwise the read would wait for good, as a process that holds the pipe makes it.
		await errors.Completion.WaitAsync(cancellationToken);

		await Assert.That(stderr.ReadCanceled).IsTrue();
		await Assert.That(stderr.Reads).IsEqualTo(2);
		await Assert.That(console.ToString()).IsEqualTo("early\n");
		await Assert.That(errors.Describe("It failed.")).IsEqualTo($"It failed. Its stderr:{Environment.NewLine}early");
	}

	[Test]
	[Timeout(30_000)]
	public async Task ErrorTail_WhoseReadHeedsNeitherItsTokenNorTheClose_RelaysNothingThatTheReadBringsAfterTheTimeout_NorKeepsItForTheMessage(CancellationToken cancellationToken)
	{
		using StubbornReader stderr = new();
		using StringWriter console = new();

		ChildProcess.ErrorTail errors = ChildProcess.ErrorTail.Relay(stderr, console);
		await stderr.Waiting.WaitAsync(cancellationToken);
		await errors.WaitForEndAsync("program", TimeSpan.Zero);
		await Assert.That(stderr.IsClosed).IsTrue();
		// Late output, which a relay that went on would write to the console of the next run.
		stderr.Bring("late\n");
		await errors.Completion.WaitAsync(cancellationToken);

		await Assert.That(console.ToString()).IsEqualTo("early\n");
		await Assert.That(stderr.Reads).IsEqualTo(2);
		await Assert.That(errors.Describe("It failed.")).IsEqualTo($"It failed. Its stderr:{Environment.NewLine}early");
	}

	[Test]
	[Timeout(30_000)]
	public async Task ErrorTail_OfAReadThatFails_EndsTheWaitWithoutTheFailure_AndDescribesWhatCameBefore(CancellationToken cancellationToken)
	{
		using StubbornReader stderr = new();

		ChildProcess.ErrorTail errors = ChildProcess.ErrorTail.Relay(stderr, TextWriter.Null);
		await stderr.Waiting.WaitAsync(cancellationToken);
		stderr.Fail(new IOException("The pipe broke."));
		await errors.WaitForEndAsync("program", ChildProcess.OutputTimeout);

		await Assert.That(errors.Describe("It failed.")).IsEqualTo($"It failed. Its stderr:{Environment.NewLine}early");
		await Assert.That(stderr.IsClosed).IsTrue();
	}

	[Test]
	[Timeout(30_000)]
	public async Task ErrorTail_WhoseReadFailsOnlyAfterTheTimeout_LeavesNoExceptionUnobserved(CancellationToken cancellationToken)
	{
		using StubbornReader stderr = new();
		ChildProcess.ErrorTail errors = ChildProcess.ErrorTail.Relay(stderr, TextWriter.Null);
		await stderr.Waiting.WaitAsync(cancellationToken);
		await errors.WaitForEndAsync("program", TimeSpan.Zero);

		// The relay must still own the read and finish successfully: after a timeout no caller will observe a fault.
		await Assert.That(errors.Completion.IsCompleted).IsFalse();
		stderr.Fail(new IOException("The pipe broke once the wait gave up on it."));
		await errors.Completion.WaitAsync(cancellationToken);
	}

	private static (string Program, string[] Arguments) Shell(string windows, string unix)
	{
		return OperatingSystem.IsWindows() ? ("cmd.exe", ["/d", "/c", windows]) : ("/bin/sh", ["-c", unix]);
	}

	/// <summary>Whether a process ends within a time, or has ended already, which the system then no longer lists.</summary>
	private static bool Ends(int id, TimeSpan timeout)
	{
		try
		{
			using Process process = Process.GetProcessById(id);
			return process.WaitForExit(timeout);
		}
		catch (ArgumentException)
		{
			return true;
		}
	}

	private static void Kill(int? id)
	{
		if (id is null)
		{
			return;
		}

		try
		{
			using Process process = Process.GetProcessById(id.Value);
			process.Kill();
		}
		catch (ArgumentException)
		{
		}
	}

	/// <summary>
	/// A stderr whose first read brings a line and whose second waits, as a pipe that a descendant holds, until the test brings a line or a failure or what the reader heeds ends it; later reads find the end.
	/// </summary>
	private sealed class StubbornReader(Heeds heeds = Heeds.Neither) : TextReader
	{
		private readonly TaskCompletionSource<string> _late = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
		[SuppressMessage("Usage", "CA2213", Justification = "The second read may take its token as the test closes the reader; it has no timer and no linked token, so there is nothing to release.")]
		private readonly CancellationTokenSource _closing = new();
		private Task<string>? _read;

		/// <summary>Completes once the second read waits.</summary>
		public Task Waiting => _waiting.Task;

		public int Reads { get; private set; }

		public bool IsClosed => _closing.IsCancellationRequested;

		public bool ReadCanceled => _read is { IsCanceled: true };

		/// <summary>Ends the second read with a line.</summary>
		public void Bring(string line)
		{
			_late.SetResult(line);
		}

		/// <summary>Ends the second read with a failure.</summary>
		public void Fail(Exception exception)
		{
			_late.SetException(exception);
		}

		public override async ValueTask<int> ReadAsync(Memory<char> buffer, CancellationToken cancellationToken = default)
		{
			string line;
			switch (++Reads)
			{
				case 1:
					line = "early\n";
					break;
				case 2:
					CancellationToken heeded = heeds switch
					{
						Heeds.Neither => CancellationToken.None,
						Heeds.TheToken => cancellationToken,
						Heeds.TheClose => _closing.Token,
						_ => throw new ArgumentOutOfRangeException(nameof(heeds)),
					};
					_read = _late.Task.WaitAsync(heeded);
					_waiting.SetResult();
					line = await _read;
					break;
				default:
					return 0;
			}

			line.CopyTo(buffer.Span);
			return line.Length;
		}

		protected override void Dispose(bool disposing)
		{
			_closing.Cancel();
			base.Dispose(disposing);
		}
	}
}
