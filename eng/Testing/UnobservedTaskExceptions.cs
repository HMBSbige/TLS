using System.Text;

namespace Testing;

/// <summary>Tells where the unobserved task exceptions that TUnit fails the run for (<see cref="TestRunSettings.FailOnUnobservedTaskExceptions" />) may come from, as those failures name no test.</summary>
/// <remarks>
/// The session artifact records each faulted task's runtime type (which can identify the async method), exception and stack trace alongside the running and recently finished tests.
/// A task is collected once unreachable, while its test still runs or some time after it ended, at a collection that the allocations of other tests bring, so these lists name candidates only.
/// With <c>TESTS_COLLECT_AFTER_EACH_TEST=1</c> the garbage is also collected after each test, which raises the chance that an exception is reported as the test that left its task ends, and with <c>--maximum-parallel-tests 1</c> before the next test starts; the tests named are still candidates only.
/// A task that the test instance refers to, that its disposal leaves or that runs on in the background comes at a later collection, under the tests that run or ended then.
/// Collecting after each test slows the run and pauses every test thread, which tests that time what they do may take for slowness of the code, so it is for finding the source of an exception that a report of a run without it tells too little of.
/// </remarks>
public static class UnobservedTaskExceptions
{
	/// <summary>The most tests that ended last that a report names.</summary>
	private const int Recent = 32;

	private static readonly bool CollectAfterEachTest = Environment.GetEnvironmentVariable("TESTS_COLLECT_AFTER_EACH_TEST") is "1";

	private static readonly Lock Sync = new();

	/// <summary>Active tests keyed by context, guarded by <see cref="Sync" />.</summary>
	private static readonly Dictionary<TestContext, string> Running = new(ReferenceEqualityComparer.Instance);

	/// <summary>Recently finished tests in completion order, guarded by <see cref="Sync" />.</summary>
	private static readonly Queue<string> Ended = new();

	/// <summary>The report, one entry for each exception, guarded by <see cref="Sync" />.</summary>
	private static readonly StringBuilder Report = new();

	private static int _count;

	[Before(HookType.TestSession)]
	public static void Watch()
	{
		TaskScheduler.UnobservedTaskException += Note;
	}

	[BeforeEvery(HookType.Test)]
	public static void Started(TestContext context)
	{
		string name = Name(context);
		lock (Sync)
		{
			Running[context] = name;
		}
	}

	/// <summary>
	/// Moves the test to those that ended and, with TESTS_COLLECT_AFTER_EACH_TEST=1, then collects the garbage, so that in a serial run the test is the last that ended.
	/// </summary>
	/// <remarks>
	/// This hook runs before TUnit disposes the instance, while tasks referenced by its fields are still reachable.
	/// No later point takes the test alone: <c>TestContext.Events.OnDispose</c>, raised once TUnit disposed the instance, takes no handler from a hook, as TUnit gives it out read-only; and with --maximum-parallel-tests 1 TUnit still holds the instance as the hooks of the next test run, so a collection there would report what the instance held under the next test.
	/// </remarks>
	[AfterEvery(HookType.Test)]
	public static void Finished(TestContext context)
	{
		lock (Sync)
		{
			if (Running.Remove(context, out string? name))
			{
				if (Ended.Count is Recent)
				{
					_ = Ended.Dequeue();
				}

				Ended.Enqueue(name);
			}
		}

		if (CollectAfterEachTest)
		{
			Collect();
		}
	}

	/// <summary>Collects the garbage, so that the report has the tasks that the last tests left too, which TUnit would collect only after the hooks of the session, and lists the report among the artifacts of the session when it has an exception.</summary>
	[After(HookType.TestSession)]
	public static void Flush(TestSessionContext context)
	{
		Collect();
		TaskScheduler.UnobservedTaskException -= Note;
		string report;
		lock (Sync)
		{
			if (_count is 0)
			{
				return;
			}

			report = Report.ToString();
		}

		string path = Path.Combine(TestContext.ResultsDirectory ?? Path.GetTempPath(), $"{AppDomain.CurrentDomain.FriendlyName}-{Environment.ProcessId}-unobserved-task-exceptions.txt");
		Directory.CreateDirectory(Path.GetDirectoryName(path) ?? ".");
		File.WriteAllText(path, report);
		context.AddArtifact(new Artifact { File = new FileInfo(path), DisplayName = "Unobserved task exceptions" });
	}

	/// <summary>Collects every generation and waits for the finalizers, twice, as a finalizer that runs may leave more to collect.</summary>
	private static void Collect()
	{
		for (int pass = 0; pass < 2; ++pass)
		{
			GC.Collect();
			GC.WaitForPendingFinalizers();
		}
	}

	private static void Note(object? sender, UnobservedTaskExceptionEventArgs arguments)
	{
		lock (Sync)
		{
			if (_count is 0)
			{
				Report.Append(CollectAfterEachTest
					? "The garbage was collected after each test, which raises the chance that the test that left a task is among those that ran as its exception was reported, or the last that ended before; the tests named are still candidates only, as a task that a test's instance refers to, that its disposal leaves or that runs on in the background is reported at a later collection, under the tests of then.\n\n"
					: "The task of each exception was collected once unreachable, while the test that left it ran or some time after it ended, so the tests named are candidates only; TESTS_COLLECT_AFTER_EACH_TEST=1, with --maximum-parallel-tests 1, raises the chance that each is reported as the test that left its task ends.\n\n");
			}

			++_count;
			Report.Append($"== Exception {_count}, of a {sender?.GetType().ToString() ?? "task"}\n");
			AppendTests("Tests that ran as it was reported", Running.Values.Order(StringComparer.Ordinal));
			AppendTests("Tests that ended last before, the latest last", Ended);
			Report.Append(arguments.Exception.ToString().ReplaceLineEndings("\n")).Append("\n\n");
		}
	}

	/// <summary>
	/// Appends a list of tests, one on each line.
	/// The caller holds <see cref="Sync" />.
	/// </summary>
	private static void AppendTests(string heading, IEnumerable<string> tests)
	{
		Report.Append(heading).Append(":\n");
		bool any = false;
		foreach (string test in tests)
		{
			Report.Append("  ").Append(test).Append('\n');
			any = true;
		}

		if (!any)
		{
			Report.Append("  none\n");
		}
	}

	/// <summary>The class and the display name of a test, on one line, as an argument of a test may have line breaks.</summary>
	private static string Name(TestContext context)
	{
		return $"{context.Metadata.TestDetails.ClassType.Name}.{context.Metadata.DisplayName}".ReplaceLineEndings(" ");
	}
}
