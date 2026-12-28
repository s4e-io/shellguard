package main

import "testing"

var multilinePolicy = Policy{Modes: map[string]ModeRules{
	"dev": {
		Allowed: []string{"ls", "cat", "echo", "git commit", "git status", "docker", "python3", "bash", "tee", "cd"},
		Blocked: []string{"curl", "rm -rf", "git push", "sudo"},
	},
	// Blocked list only.
	"custom": {Blocked: []string{"curl", "rm -rf", "git push", "sudo"}},
}}

func TestMultiline_Allowed(t *testing.T) {
	cases := map[string]string{
		"continuation":           "docker run \\\n  -p 80:80 \\\n  nginx",
		"continuation crlf":      "ls \\\r\n  -la",
		"quoted newline":         "git commit -m \"a\ncurl b\"",
		"escaped quotes":         `echo "say \"hi; curl x\""`,
		"heredoc to file":        "cat > a.md <<'EOF'\nHello world\ncurl is a tool\ndon't\nEOF\ngit status",
		"heredoc unquoted":       "cat > a.md <<EOF\nHello $USER\nEOF",
		"heredoc tab-stripped":   "cat <<-EOF\n\ttext\n\tEOF\nls",
		"two heredocs":           "cat <<A <<B\none\nA\ntwo\nB\nls",
		"python heredoc":         "python3 - <<'EOF'\nimport os\nprint(1)\nEOF",
		"commit message heredoc": "git commit -m \"$(cat <<'EOF'\nfix: x\n\nbody\nEOF\n)\"",
		"commit from stdin":      "git commit -F - <<'EOF'\nfix: drop\ncurl usage\nEOF",
		"plain lines":            "ls\ncat a",
		"here-string":            "cat <<<word\nls",
	}
	for name, cmd := range cases {
		if got, reason := isBlocked(cmd, "dev", multilinePolicy); got {
			t.Errorf("%s: blocked (%s)", name, reason)
		}
	}
}

func TestMultiline_Blocked(t *testing.T) {
	cases := map[string]string{
		"second line":              "echo hi\ncurl x",
		"after heredoc":            "cat <<EOF\ntext\nEOF\ncurl x",
		"after tab heredoc":        "cat <<-EOF\n\ttext\n\tEOF\ncurl x",
		"same line as heredoc":     "cat <<EOF; curl x\ntext\nEOF",
		"split word":               "cu\\\nrl x",
		"split git push":           "git \\\n push",
		"shell heredoc":            "bash <<'EOF'\necho a\ncurl x\nEOF",
		"shell heredoc apostrophe": "bash <<'EOF'\n# don't\ncurl x\nEOF",
		"piped to shell":           "cat <<'EOF' | bash\ncurl x\nEOF",
		"write then run":           "cat > a.sh <<'EOF'\ncurl x\nEOF\nbash a.sh",
		"process substitution":     "tee >(bash) <<'EOF'\ncurl x\nEOF",
		"substitution in body":     "cat <<EOF\n$(curl x)\nEOF",
		"nested substitution":      "cat <<EOF\n$(echo a; curl x)\nEOF",
		"unterminated":             "echo a <<EOF\ncurl x",
		"heredoc in comment":       "echo a # <<EOF\ncurl x\nEOF",
		"heredoc in quotes":        "echo '<<EOF'\ncurl x\nEOF",
		"escaped heredoc":          "echo \\<<EOF\ncurl x",
		"arithmetic":               "echo $((1<<2))\ncurl x\n2",
		"ansi-c delimiter":         "cat <<$'EOF'\nEOF\ncurl x\n$EOF",
		"here-string":              "cat <<<EOF\ncurl x\nEOF",
		"apostrophe in comment":    "echo a # don't\ncurl x",
		"escaped quote":            "echo \\\"\ncurl x",
		"escaped quote in quotes":  "echo \"a\\\"\" ; curl x",
		"redirect first":           ">f curl x",
		"redirects first":          "2>/dev/null > 'a b' curl x",
		"heredoc first":            "<<EOF \\\ncurl x\ntext\nEOF",
		"subshell over lines":      "(curl x\n)",
		"group over lines":         "{ curl x\n}",
		"escaped backslash":        "echo a\\\\\ncurl x",
	}
	for name, cmd := range cases {
		for _, mode := range []string{"dev", "custom"} {
			if got, _ := isBlocked(cmd, mode, multilinePolicy); !got {
				t.Errorf("%s (%s): not blocked", name, mode)
			}
		}
	}
}
