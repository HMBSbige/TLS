using System.Runtime.InteropServices;

namespace RfcTrace;

internal static class DictionaryExtensions
{
	extension<TKey, TValue>(Dictionary<TKey, TValue> dictionary) where TKey : notnull where TValue : class, new()
	{
		/// <summary>Creates a value for a missing key and returns the stored instance.</summary>
		public TValue GetOrAdd(TKey key)
		{
			return CollectionsMarshal.GetValueRefOrAddDefault(dictionary, key, out _) ??= new TValue();
		}
	}
}
