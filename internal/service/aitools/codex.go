package aitools

import (
	"slices"
	"strconv"
	"strings"
)

// ParseCodex reads the [mcp_servers.<name>] tables of Codex's config.toml. It
// reads only the command, args and url keys of those tables, so no TOML
// library is needed. Their subtables (env, http_headers) are never read.
func ParseCodex(data []byte) []Item {
	p := codexParser{lines: strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")}
	for len(p.lines) > 0 {
		line := strings.TrimSpace(p.lines[0])
		p.lines = p.lines[1:]
		if strings.HasPrefix(line, "[") {
			p.table(line)
		} else if key, value, ok := strings.Cut(line, "="); ok && line[0] != '#' {
			p.setting(strings.TrimSpace(key), strings.TrimSpace(value))
		}
	}
	p.flush()
	return p.items
}

type codexParser struct {
	lines []string // not read yet
	items []Item
	name  string
	cur   *server // the server whose table this is; nil in any other table
}

func (p *codexParser) flush() {
	if p.cur != nil {
		p.items = append(p.items, p.cur.item(ClientCodex, p.name))
	}
	p.cur = nil
}

func (p *codexParser) table(header string) {
	p.flush()
	if name, ok := codexTable(header); ok {
		p.name, p.cur = name, &server{}
	}
}

// setting reads one key. Text and arrays over several lines are read to their
// end in every table, so nothing in them is taken for a table or key.
func (p *codexParser) setting(key, value string) {
	if q := multilineQuote(value); q != "" {
		p.skipPast(q)
		return
	}
	var args []string
	if strings.HasPrefix(value, "[") {
		var used int
		args, used = tomlStrings(value, p.lines)
		p.lines = p.lines[used:]
	}
	if p.cur == nil {
		return
	}
	switch key {
	case "args":
		p.cur.args = args
	case "command":
		p.cur.command, _, _ = tomlString(value)
	case "url":
		p.cur.url, _, _ = tomlString(value)
	}
}

// skipPast drops the lines up to and including the one with q.
func (p *codexParser) skipPast(q string) {
	end := slices.IndexFunc(p.lines, func(l string) bool { return strings.Contains(l, q) })
	if end < 0 {
		p.lines = nil
		return
	}
	p.lines = p.lines[end+1:]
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
		if s == "" || s[0] == '#' {
			if used >= len(more) {
				return nil, used
			}
			s = more[used]
			used++
			continue
		}
		if s[0] == ']' {
			break
		}
		v, rest, ok := arrayString(s)
		if ok {
			values = append(values, v)
		}
		valid, s = valid && ok, rest
	}
	if !valid {
		return nil, used
	}
	return values, used
}

// arrayString reads the string s starts with. When there is none, rest is
// where to go on looking for the end of the array: after a broken string that
// is the next line, which keeps a crafted file from taking quadratic time.
func arrayString(s string) (value, rest string, ok bool) {
	value, rest, ok = tomlString(s)
	if !ok && s[0] != '"' && s[0] != '\'' {
		rest = s[1:]
	}
	return value, rest, ok
}
