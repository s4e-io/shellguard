package main

import (
	"regexp"
	"runtime"
	"strings"
)

// heredoc is the body of a <<WORD redirection, taken out of the command text.
type heredoc struct {
	body    string
	literal bool // quoted delimiter: the shell expands nothing in the body
}

// heredocStart matches only plain delimiters. Anything fancier (<<$'x', <<"a\b")
// is left in the command and checked as code, so a delimiter we would read
// differently from the shell can never hide commands in a "body".
var heredocStart = regexp.MustCompile(`^<<(-?)[ \t]*(?:'([\w.!+-]+)'|"([\w.!+-]+)"|(\\?)([\w.!+-]+))(?:$|[\s;&|<>)])`)

// leadingRedirects matches redirections written before the command name.
var leadingRedirects = regexp.MustCompile(`^(?:[0-9]*(?:<<<|<<-?|<>|>>|>\||&>>?|[<>]&?) ?(?:'[^']*'|"[^"]*"|[^\s'"<>()]+) ?)+`)

// prepareCommand rewrites a command so splitChained can split it on newlines:
//   - backslash-newline is removed, as the shell does
//   - quotes that do not quote (escaped, or inside a comment) are blanked, so
//     they cannot make the splitter treat the following lines as quoted text
//   - heredoc bodies are returned separately
func prepareCommand(cmd string) (string, []heredoc) {
	cmd = strings.ReplaceAll(cmd, "\r\n", "\n")
	var out strings.Builder
	var docs []heredoc
	type open struct {
		word           string
		stripTabs, lit bool
	}
	var pending []open
	inSingle, inDouble, inComment := false, false, false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case inComment && ch != '\n':
			if ch == '\'' || ch == '"' {
				ch = ' '
			}
			out.WriteByte(ch)
		case ch == '\\' && !inSingle && i+1 < len(cmd):
			i++
			switch cmd[i] {
			case '\n':
			case '\'', '"':
				out.WriteString(`\ `)
			default:
				out.WriteByte(ch)
				out.WriteByte(cmd[i])
			}
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
			out.WriteByte(ch)
		case ch == '"' && !inSingle:
			inDouble = !inDouble
			out.WriteByte(ch)
		case inSingle || inDouble:
			out.WriteByte(ch)
		case ch == '#' && (i == 0 || strings.IndexByte(" \t\n;&|()", cmd[i-1]) >= 0):
			inComment = true
			out.WriteByte(ch)
		case strings.HasPrefix(cmd[i:], "<<<"):
			out.WriteString("<<<")
			i += 2
		case strings.HasPrefix(cmd[i:], "<<"):
			if m := heredocStart.FindStringSubmatch(cmd[i:]); m != nil {
				pending = append(pending, open{m[2] + m[3] + m[5], m[1] != "", m[5] == "" || m[4] != ""})
			}
			out.WriteString("<<")
			i++
		case ch == '\n':
			inComment = false
			out.WriteByte(ch)
			for _, p := range pending {
				body, n, ok := heredocBody(cmd[i+1:], p.word, p.stripTabs)
				if !ok {
					break // no terminator: keep the text as code
				}
				docs = append(docs, heredoc{body, p.lit})
				i += n
			}
			pending = nil
		default:
			out.WriteByte(ch)
		}
	}
	return out.String(), docs
}

// heredocBody returns the text before the terminator line and the number of
// bytes consumed including that line.
func heredocBody(s, word string, stripTabs bool) (body string, n int, ok bool) {
	for n < len(s) {
		line, _, hasNL := strings.Cut(s[n:], "\n")
		next := n + len(line)
		if hasNL {
			next++
		}
		if stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == word {
			return s[:n], next, true
		}
		n = next
	}
	return "", 0, false
}

// dataCommands never run their input or a file as code. A heredoc is treated as
// plain text only when every command around it is one of these; otherwise the
// body may be executed ("bash <<EOF", "cat <<EOF | sh", write then run).
var dataCommands = map[string]bool{
	"cat": true, "tee": true, "echo": true, "printf": true, "ls": true,
	"cd": true, "pwd": true, "mkdir": true, "grep": true, "wc": true,
	"head": true, "tail": true, "sort": true, "jq": true, "true": true,
}

var gitDataCommands = map[string]bool{
	"add": true, "commit": true, "status": true, "diff": true, "log": true, "tag": true,
}

func handlesDataOnly(segments []string) bool {
	for _, s := range segments {
		if strings.Contains(s, "$(") || strings.Contains(s, "`") ||
			strings.Contains(s, "<(") || strings.Contains(s, ">(") {
			return false
		}
		f := strings.Fields(s)
		if len(f) == 0 || dataCommands[f[0]] {
			continue
		}
		if f[0] == "git" && len(f) > 1 && gitDataCommands[f[1]] {
			continue
		}
		return false
	}
	return true
}

// executedText returns the pieces of heredoc bodies the shell may run. They are
// checked against the blocked list only: a body is not a list of commands the
// allowed list could describe (it may be Python, SQL or prose).
func executedText(segments []string, docs []heredoc) []string {
	dataOnly := handlesDataOnly(segments)
	var out []string
	for _, d := range docs {
		if !dataOnly {
			// Line by line: an apostrophe in the text must not hide later lines.
			joined := strings.ReplaceAll(d.body, "\\\n", "")
			for _, line := range strings.Split(joined, "\n") {
				if strings.TrimSpace(line) != "" {
					out = append(out, splitChained(line)...)
				}
			}
		}
		if !d.literal {
			for _, sub := range extractSubshells(d.body) {
				out = append(out, splitChained(sub)...)
			}
		}
	}
	return out
}

// foreignSegments covers Windows, where the command may be for cmd.exe or
// PowerShell: there a backslash neither escapes a quote nor continues a line,
// so the untouched text is checked against the blocked list as well.
func foreignSegments(command string) []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	return splitChained(command)
}
