namespace Tls.Engine;

/// <summary>Byte ranges kept as sorted, non-overlapping [start, end) pairs; touching ranges merge.</summary>
internal sealed class RangeSet
{
	private readonly List<(int Start, int End)> _ranges = [];

	public int CoveredLength
	{
		get
		{
			int length = 0;
			foreach ((int start, int end) in _ranges)
			{
				length += end - start;
			}

			return length;
		}
	}

	public void Add(int start, int end)
	{
		int index = 0;
		while (index < _ranges.Count && _ranges[index].End < start)
		{
			++index;
		}

		while (index < _ranges.Count && _ranges[index].Start <= end)
		{
			start = Math.Min(start, _ranges[index].Start);
			end = Math.Max(end, _ranges[index].End);
			_ranges.RemoveAt(index);
		}

		_ranges.Insert(index, (start, end));
	}

	public void CopyFrom(RangeSet other)
	{
		_ranges.Clear();
		_ranges.AddRange(other._ranges);
	}

	public bool Covers(int start, int end)
	{
		foreach ((int s, int e) in _ranges)
		{
			if (s > start)
			{
				return false;
			}

			if (end <= e)
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>The first uncovered subrange of [<paramref name="start" />, <paramref name="end" />), or an empty range if fully covered.</summary>
	public (int Start, int End) FirstGap(int start, int end)
	{
		if (start >= end)
		{
			return (end, end);
		}

		foreach ((int s, int e) in _ranges)
		{
			if (e <= start)
			{
				continue;
			}

			if (s > start)
			{
				return (start, Math.Min(s, end));
			}

			start = e;
			if (start >= end)
			{
				return (end, end);
			}
		}

		return (start, end);
	}
}
