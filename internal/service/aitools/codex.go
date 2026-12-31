package aitools

import (
	"strconv"
	"strings"
)

// ParseCodex reads the [mcp_servers.<name>] tables of Codex's config.toml. It
// reads only the command, args and url keys of those tables, so no TOML
// library is needed. Their subtables (env, http_headers) are never read.
func ParseCodex(data []byte) []Item {
	var items []Item
	var cur *server
	name := ""
	flush := func() {
		if cur != nil {
			items = append(items, cur.item(ClientCodex, name))
		}
		cur = nil
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			flush()
			if n, ok := codexTable(line); ok {
				name, cur = n, &server{}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if q := multilineQuote(value); q != "" { // text over several lines: skip it
			for i++; i < len(lines) && !strings.Contains(lines[i], q); i++ {
			}
			continue
		}
		if strings.HasPrefix(value, "[") {
			var args []string
			var used int
			args, used = tomlStrings(value, lines[i+1:])
			i += used
			if cur != nil && strings.TrimSpace(key) == "args" {
				cur.args = args
			}
			continue
		}
		if cur == nil {
			continue
		}
		switch strings.TrimSpace(key) {
		case "command":
			cur.command, _, _ = tomlString(value)
		case "url":
			cur.url, _, _ = tomlString(value)
		}
	}
	flush()
	return items
}

// codexTable returns the server name of a [mcp_servers.<name>] header. The
// name may be quoted. A subtable isn't one.
func codexTable(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "[mcp_servers.")
	if !ok {
		return "", false
	}
	if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
		name, after, ok := tomlString(rest)
		return name, ok && strings.HasPrefix(after, "]")
	}
	name, _, ok := strings.Cut(rest, "]")
	return name, ok && name != "" && !strings.Contains(name, ".")
}

// multilineQuote returns the quote of a multi-line string that value opens
// and doesn't close.
func multilineQuote(value string) string {
	for _, q := range []string{`"""`, `'''`} {
		if rest, ok := strings.CutPrefix(value, q); ok && !strings.Contains(rest, q) {
			return q
		}
	}
	return ""
}

// tomlString reads the string s starts with and returns what follows it.
func tomlString(s string) (value, rest string, ok bool) {
	if s == "" {
		return "", "", false
	}
	switch s[0] {
	case '\'':
		if end := strings.IndexByte(s[1:], '\''); end >= 0 {
			return s[1 : 1+end], s[end+2:], true
		}
	case '"':
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				v, err := strconv.Unquote(s[:i+1])
				return v, s[i+1:], err == nil
			}
		}
	}
	return "", "", false
}

// tomlStrings reads an array of strings that starts in first and may go on in
// the lines after it, and returns how many of those it used. An array with
// anything else in it gives nil.
func tomlStrings(first string, more []string) (values []string, used int) {
	s, valid := first[1:], true
	for {
		s = strings.TrimLeft(s, " \t,")
		switch {
		case s == "" || s[0] == '#':
			if used >= len(more) {
				return nil, used
			}
			s = more[used]
			used++
		case s[0] == ']':
			if !valid {
				return nil, used
			}
			return values, used
		default:
			v, rest, ok := tomlString(s)
			if !ok {
				// Still find the end. After a broken string that is the rest
				// of the line, which keeps this linear.
				valid = false
				if s[0] == '"' || s[0] == '\'' {
					s = rest
				} else {
					s = s[1:]
				}
				continue
			}
			values, s = append(values, v), rest
		}
	}
}
