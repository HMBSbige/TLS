namespace RfcTrace;

internal static class Plural
{
	public static string Of(int count, string one, string many)
	{
		return $"{count} {(count is 1 ? one : many)}";
	}
}
