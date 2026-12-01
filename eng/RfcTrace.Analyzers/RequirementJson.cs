using System.Text;

namespace RfcTrace.Analyzers;

/// <summary>Collects string IDs from objects in the top-level requirements array in file order.</summary>
/// <remarks>
/// Validates JSON syntax (RFC 8259) throughout the text but keeps only those IDs.
/// An "id" anywhere else, such as in the notes of a related view, is not a requirement.
/// </remarks>
internal sealed class RequirementJson(string text)
{
	private const int MaxDepth = 64;

	private int _position;

	/// <summary>Returns IDs in document order, including repeated IDs.</summary>
	/// <exception cref="RequirementJsonException">Invalid JSON, nesting over 64 levels, a non-object root, or a malformed requirements array or entry.</exception>
	public static List<string> ReadIds(string text)
	{
		RequirementJson reader = new(text);
		List<string> ids = [];
		reader.SkipWhitespace();
		if (reader.Peek() is not '{')
		{
			throw reader.Error("The file is not a JSON object.");
		}

		reader.ReadObject(1, key =>
		{
			if (key is "requirements")
			{
				reader.ReadRequirements(ids);
			}
			else
			{
				reader.SkipValue(2);
			}
		});
		reader.SkipWhitespace();
		if (reader._position < text.Length)
		{
			throw reader.Error("Text follows the end of the JSON object.");
		}

		return ids;
	}

	private void ReadRequirements(List<string> ids)
	{
		if (Peek() is not '[')
		{
			throw Error("requirements is not an array.");
		}

		ReadArray(2, () =>
		{
			if (Peek() is not '{')
			{
				throw Error($"Requirement {ids.Count + 1} is not an object.");
			}

			int start = _position;
			string? id = null;
			ReadObject(3, key =>
			{
				if (key is "id")
				{
					if (Peek() is not '"')
					{
						throw Error($"The id of requirement {ids.Count + 1} is not a string.");
					}

					id = ReadString();
				}
				else
				{
					SkipValue(4);
				}
			});

			if (id is null)
			{
				_position = start;
				throw Error($"Requirement {ids.Count + 1} has no id.");
			}

			ids.Add(id);
		});
	}

	/// <summary>Calls <paramref name="member"/> with each key while the reader points to its value.</summary>
	private void ReadObject(int depth, Action<string> member)
	{
		CheckDepth(depth);
		++_position;
		SkipWhitespace();
		if (Peek() is '}')
		{
			++_position;
			return;
		}

		while (true)
		{
			if (Peek() is not '"')
			{
				throw Error("Expected a property name.");
			}

			string key = ReadString();
			SkipWhitespace();
			Expect(':');
			SkipWhitespace();
			member(key);
			SkipWhitespace();
			if (Peek() is ',')
			{
				++_position;
				SkipWhitespace();
				continue;
			}

			Expect('}');
			return;
		}
	}

	/// <summary>Reads an array at the current position, calling <paramref name="element"/> at each element.</summary>
	private void ReadArray(int depth, Action element)
	{
		CheckDepth(depth);
		++_position;
		SkipWhitespace();
		if (Peek() is ']')
		{
			++_position;
			return;
		}

		while (true)
		{
			element();
			SkipWhitespace();
			if (Peek() is ',')
			{
				++_position;
				SkipWhitespace();
				continue;
			}

			Expect(']');
			return;
		}
	}

	private void SkipValue(int depth)
	{
		switch (Peek())
		{
			case '{':
				ReadObject(depth, _ => SkipValue(depth + 1));
				break;
			case '[':
				ReadArray(depth, () => SkipValue(depth + 1));
				break;
			case '"':
				ReadString();
				break;
			case 't':
				ExpectWord("true");
				break;
			case 'f':
				ExpectWord("false");
				break;
			case 'n':
				ExpectWord("null");
				break;
			case '-' or (>= '0' and <= '9'):
				SkipNumber();
				break;
			default:
				throw Error("Expected a value.");
		}
	}

	private string ReadString()
	{
		++_position;
		StringBuilder? builder = null;
		int start = _position;
		while (true)
		{
			if (_position >= text.Length)
			{
				throw Error("The string does not end.");
			}

			char c = text[_position];
			switch (c)
			{
				case '"':
					string value = builder is null ? text.Substring(start, _position - start) : builder.Append(text, start, _position - start).ToString();
					++_position;
					return value;
				case '\\':
					builder ??= new StringBuilder();
					builder.Append(text, start, _position - start);
					builder.Append(ReadEscape());
					start = _position;
					break;
				case < ' ':
					throw Error("A control character in a string must be escaped.");
				default:
					++_position;
					break;
			}
		}
	}

	private char ReadEscape()
	{
		++_position;
		char c = Peek();
		++_position;
		switch (c)
		{
			case '"' or '\\' or '/':
				return c;
			case 'b':
				return '\b';
			case 'f':
				return '\f';
			case 'n':
				return '\n';
			case 'r':
				return '\r';
			case 't':
				return '\t';
			case 'u':
				int code = 0;
				for (int i = 0; i < 4; ++i)
				{
					int digit = Peek() switch
					{
						>= '0' and <= '9' and char d => d - '0',
						>= 'a' and <= 'f' and char d => d - 'a' + 10,
						>= 'A' and <= 'F' and char d => d - 'A' + 10,
						_ => throw Error("Expected four hexadecimal digits after \\u.")
					};
					code = code * 16 + digit;
					++_position;
				}

				return (char)code;
			default:
				_position -= 2;
				throw Error("Not a JSON escape sequence.");
		}
	}

	private void SkipNumber()
	{
		if (Peek() is '-')
		{
			++_position;
		}

		if (Peek() is '0')
		{
			++_position;
		}
		else
		{
			SkipDigits();
		}

		if (Peek() is '.')
		{
			++_position;
			SkipDigits();
		}

		if (Peek() is 'e' or 'E')
		{
			++_position;
			if (Peek() is '+' or '-')
			{
				++_position;
			}

			SkipDigits();
		}
	}

	private void SkipDigits()
	{
		if (Peek() is not (>= '0' and <= '9'))
		{
			throw Error("Expected a digit.");
		}

		while (Peek() is >= '0' and <= '9')
		{
			++_position;
		}
	}

	private void ExpectWord(string word)
	{
		if (string.CompareOrdinal(text, _position, word, 0, word.Length) is not 0)
		{
			throw Error("Expected a value.");
		}

		_position += word.Length;
	}

	private void Expect(char c)
	{
		if (Peek() != c)
		{
			throw Error($"Expected '{c}'.");
		}

		++_position;
	}

	private void SkipWhitespace()
	{
		while (Peek() is ' ' or '\t' or '\n' or '\r')
		{
			++_position;
		}
	}

	private void CheckDepth(int depth)
	{
		if (depth > MaxDepth)
		{
			throw Error($"The JSON nests deeper than {MaxDepth} levels.");
		}
	}

	/// <summary>The character at the current position, or '\0' at the end of the text.</summary>
	private char Peek()
	{
		return _position < text.Length ? text[_position] : '\0';
	}

	private RequirementJsonException Error(string message)
	{
		return new RequirementJsonException(message, Math.Min(_position, text.Length));
	}
}

internal sealed class RequirementJsonException(string message, int position) : Exception(message)
{
	/// <summary>The offset in the text at which reading failed.</summary>
	public int Position { get; } = position;
}
