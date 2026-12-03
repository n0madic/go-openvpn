// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// lineRef matches a "line N" reference ("inline block" must not count).
var lineRef = regexp.MustCompile(`\bline \d+`)

// TestStrictErrorsNameLineAndDirectiveOnce pins the error shape callers show
// to users: the parse loop contributes "line N (directive):" (or "line N:" for
// inline blocks) and the strict-mode reason follows exactly once.
func TestStrictErrorsNameLineAndDirectiveOnce(t *testing.T) {
	t.Parallel()

	inlineBlock := strings.Replace(tlsAuthConfigSrc(""), "<tls-auth>",
		"<custom>\nvalue\n</custom>\n<tls-auth>", 1)
	cases := []struct {
		name string
		src  string
		want *regexp.Regexp
	}{
		{"unsupported directive", tlsAuthConfigSrc("route 10.20.0.0 255.255.0.0"),
			regexp.MustCompile(`^line \d+ \(route\): not supported in strict mode: `)},
		{"unknown directive", tlsAuthConfigSrc("vendor-x yes"),
			regexp.MustCompile(`^line \d+ \(vendor-x\): unknown directive$`)},
		{"unknown inline block", inlineBlock,
			regexp.MustCompile(`^line \d+: unsupported inline block <custom>$`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse(strings.NewReader(tc.src), &ParseOptions{StrictDirectives: true})
			if err == nil {
				t.Fatal("Parse accepted the profile in strict mode")
			}
			if !tc.want.MatchString(err.Error()) {
				t.Errorf("error = %q, want match for %s", err, tc.want)
			}
			if n := len(lineRef.FindAllString(err.Error(), -1)); n != 1 {
				t.Errorf("error references the line number %d times, want once: %q", n, err)
			}
		})
	}
}

// TestPermissiveModeStillIgnoresUnsupported guards the compatibility default:
// everything strict mode rejects must keep parsing, with a warning, when
// StrictDirectives is off.
func TestPermissiveModeStillIgnoresUnsupported(t *testing.T) {
	t.Parallel()

	for _, d := range []string{"route 10.20.0.0 255.255.0.0", "vendor-x yes", "keepalive 10 60"} {
		var warned []string
		_, err := Parse(strings.NewReader(tlsAuthConfigSrc(d)), &ParseOptions{
			Warn: func(line int, directive, reason string) { warned = append(warned, directive) },
		})
		if err != nil {
			t.Errorf("permissive Parse rejected %q: %v", d, err)
		}
		name, _, _ := strings.Cut(d, " ")
		found := false
		for _, w := range warned {
			found = found || w == name
		}
		if !found {
			t.Errorf("no warning for ignored directive %q (warnings: %v)", name, warned)
		}
	}
}

// TestInlineOnlyRejectsPlainRelativeAndAbsolutePaths complements the
// traversal/Windows/UNC cases: even a plain in-directory filename or a POSIX
// absolute path must be refused, because inline-only mode rejects every file
// reference rather than trying to confine them.
func TestInlineOnlyRejectsPlainRelativeAndAbsolutePaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, directive := range []string{"auth-user-pass", "ca", "cert", "key", "tls-auth", "tls-crypt"} {
		for _, path := range []string{"plain.pem", filepath.Join(dir, "abs.pem")} {
			_, err := Parse(strings.NewReader(tlsAuthConfigSrc(directive+" "+path)),
				&ParseOptions{InlineOnly: true, BaseDir: dir})
			if err == nil {
				t.Errorf("%s %q accepted in inline-only mode", directive, path)
				continue
			}
			if !strings.Contains(err.Error(), directive) || !strings.Contains(err.Error(), "inline-only mode") {
				t.Errorf("%s %q: error %q should name the directive and inline-only mode", directive, path, err)
			}
		}
	}
}

// TestInlineOnlyAuthUserPassCannotReadHostFile is the credential-disclosure
// regression: a profile pointing auth-user-pass at a host file must not get
// that file's lines as credentials in inline-only mode, while trusted mode
// (the control) still reads it.
func TestInlineOnlyAuthUserPassCannotReadHostFile(t *testing.T) {
	t.Parallel()

	creds := filepath.Join(t.TempDir(), "host-secret.txt")
	if err := os.WriteFile(creds, []byte("host-user\nhost-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := tlsAuthConfigSrc("auth-user-pass " + creds)

	trusted, err := Parse(strings.NewReader(src), &ParseOptions{})
	if err != nil {
		t.Fatalf("trusted Parse: %v", err)
	}
	if trusted.Config.Username != "host-user" || trusted.Config.Password != "host-password" {
		t.Fatalf("control: trusted mode did not read the credentials file (got %q/%q)",
			trusted.Config.Username, trusted.Config.Password)
	}

	p, err := Parse(strings.NewReader(src), &ParseOptions{InlineOnly: true})
	if err == nil {
		t.Fatalf("inline-only Parse succeeded; credentials = %q/%q", p.Config.Username, p.Config.Password)
	}
	if strings.Contains(err.Error(), "host-user") || strings.Contains(err.Error(), "host-password") {
		t.Errorf("error leaks file contents: %q", err)
	}
}

// FuzzParseStrict checks two properties on arbitrary input, with the
// filesystem excluded via InlineOnly so the fuzzer cannot read host files:
//   - Parse never panics, in either mode;
//   - strict mode cannot be bypassed: if strict parsing succeeds, permissive
//     parsing of the same bytes succeeds too and ignored nothing (no
//     directive-level warning), i.e. every accepted line was implemented or
//     explicitly classified as a safe no-op.
//
// Warnings with line 0 are profile-level notes from finalize (system CA pool,
// AllowNoServerIdentity), not ignored directives, so they are excluded.
func FuzzParseStrict(f *testing.F) {
	for _, seed := range []string{
		tlsAuthConfigSrc(""),
		tlsAuthConfigSrc("route 10.0.0.0 255.0.0.0"),
		tlsAuthConfigSrc("vendor-x yes"),
		tlsAuthConfigSrc("keepalive 10 60"),
		tlsAuthConfigSrc("setenv UV_X y\nsetenv CLIENT_CERT 0"),
		tlsAuthConfigSrc("dev tap"),
		tlsAuthConfigSrc("auth-retry interact"),
		tlsAuthConfigSrc("remote-cert-tls client"),
		tlsAuthConfigSrc("<connection>\nremote a 1\n</connection>"),
		tlsAuthConfigSrc("<custom>\nx\n</custom>"),
		tlsAuthConfigSrc("verb 3 # trailing comment\nmute 5"),
		"",
		"<",
		"remote",
		"\"unterminated",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, src string) {
		var warned []string
		_, strictErr := Parse(strings.NewReader(src), &ParseOptions{StrictDirectives: true, InlineOnly: true})
		_, permErr := Parse(strings.NewReader(src), &ParseOptions{
			InlineOnly: true,
			Warn: func(line int, directive, reason string) {
				if line > 0 {
					warned = append(warned, directive+": "+reason)
				}
			},
		})
		if strictErr != nil {
			return
		}
		if permErr != nil {
			t.Fatalf("strict accepted input that permissive rejects (%v):\n%q", permErr, src)
		}
		if len(warned) > 0 {
			t.Fatalf("strict accepted input with ignored directives %v:\n%q", warned, src)
		}
	})
}
