package values

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

const text = "# made up\r\nzone-of-tests\r\n\n  Server-One.example\tcloudflare,server-one.example \nk8s-7f3a\n\u00c9t\u00e9-Vps\tovh\n"

func list(t testing.TB) *List {
	t.Helper()
	l, err := Parse(strings.NewReader("\ufeff" + text))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestParse(t *testing.T) {
	if l := list(t); len(l.entries) != 4 || l.entries[1].line != 4 || l.length != len("k8s-7f3a") {
		t.Errorf("read as %v", l)
	}
	for _, bad := range []string{
		"", "# only a comment\n", "abc", "a value", "value # comment", "value\t", "value\tOne", "value\ta b", "value\ta,,b", "value\ta\tb", "\tservice",
		"good-one\nabc", "v\x00alue", "val\xffue", "\xff\xfev\x00a\x00", "value\u00a0",
	} {
		_, err := Parse(strings.NewReader(bad))
		if err == nil {
			t.Errorf("%q is accepted", bad)
		} else if strings.Contains(err.Error(), "value ") && strings.Contains(err.Error(), "good-one") {
			t.Errorf("%q: the message holds a value: %v", bad, err)
		}
	}
}

func escaped(s string) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "\\u%04X", u)
	}
	return b.String()
}

func percent(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, "%%%02x", c)
	}
	return b.String()
}

func wrap(s string) string { return strings.Join(strings.SplitAfter(s, "Z"), "\r\n") }

// folded cuts base64 as PEM does.
func folded(s string) string {
	var b strings.Builder
	for ; len(s) > 64; s = s[64:] {
		b.WriteString(s[:64] + "\n")
	}
	return b.String() + s
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func wide(s string) string { return strings.Join(strings.Split(s, ""), "\x00") + "\x00" }

func same(s string) string { return s }

// nested writes a text as JSON does inside another JSON text.
func nested(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) }

var ways = map[string]func(string) string{
	"plain": same, "upper": strings.ToUpper, "url": url.QueryEscape, "percent": percent, "json": escaped, "in json": nested, "base64": b64, "base64 url": b64url, "utf-16": wide,
	"real utf-16": func(s string) string {
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		return string(b)
	},
	"yaml": func(s string) string {
		return strings.ReplaceAll(wrap(b64("some text before it, "+s+", and after")), "\r\n", "\n\t    ")
	},
	"wrapped": func(s string) string { return wrap(b64("some text before it, " + s + ", and after")) },
}

func TestCheck(t *testing.T) {
	l := list(t)
	for value, line := range map[string]int{"zone-of-tests": 2, "server-one.example": 4, "K8S-7F3A": 5, "\u00e9T\u00c9-vps": 6} {
		for one, first := range ways {
			for two, second := range ways {
				if two == "upper" && one != "plain" {
					continue // what is encoded is lost in capitals
				}
				if one == "real utf-16" && (two == "json" || two == one) && line == 6 {
					continue // the test's own encoders lose the bytes that are not UTF-8
				}
				for _, around := range [][2]string{{"", ""}, {"see ", " there"}, {"a/b/", "/c"}, {`{"content":"`, `"}`}, {"x", ""}, {"xy", ""}, {"xyz", "abc"}, {`\ud83d`, ""}, {"%4", ""}, {`\u00`, ""}} {
					sent := around[0] + second(around[0]+first(value)+around[1]) + around[1]
					var f *Found
					if err := l.Check("body", []byte(sent)); !errors.As(err, &f) || f.Line != line || f.Where != "body" {
						t.Errorf("%s in %s, %q: %v", one, two, around, err)
					} else if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(value)) {
						t.Errorf("the message holds the value: %v", err)
					}
				}
			}
		}
	}
	for _, sent := range []string{"", "hello", "zone-of-test", "zone of tests", "%", "%zz", "\\", "\\u12", "\\ud83d", strings.Repeat("QUJD", 1000), "server-one"} {
		if err := l.Check("url", []byte(sent)); err != nil {
			t.Errorf("%q: %v", sent, err)
		}
	}
}

func TestLatin(t *testing.T) {
	l := list(t)
	for _, sent := range []string{"/%C9t%E9-Vps", "/%c9T%e9-vps", "\xc9t\xe9-Vps", b64("\xc9t\xe9-Vps")} {
		if err := l.Check("url", []byte(sent)); err == nil {
			t.Errorf("%q passes", sent)
		}
	}
}

// JSON in JSON, as an ordinary encoder writes it.
func TestNested(t *testing.T) {
	l := list(t)
	emoji, err := Parse(strings.NewReader("team-\U0001F600-one\ncorp\\ubeef1\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, sent := range []string{`zo\u006ee-of-tests`, nested(`zo\u006ee-of-tests`), nested(nested(`zo\u006ee-of-tests`)), nested(nested(escaped("zone-of-tests")))} {
		if err := l.Check("body", []byte(sent)); err == nil {
			t.Errorf("not found in %s", sent)
		}
	}
	for _, sent := range []string{`team-\ud83d\ude00-one`, nested(`team-\ud83d\ude00-one`), nested(nested(`team-\ud83d\ude00-one`)), `corp\ubeef1`, nested(`corp\ubeef1`)} {
		if err := emoji.Check("body", []byte(sent)); err == nil {
			t.Errorf("not found in %s", sent)
		}
	}
}

// TestTangled: what is made to be slow to check is refused, soon, even where unreadable content may leave.
func TestTangled(t *testing.T) {
	l := list(t)
	for name, unit := range map[string]string{
		"escapes": "%0a+%5c%25%30%61+\\u0041+abcdefghijklmnopqrst\x00\xe9",
		"nested":  b64(strings.Repeat("%0a+%25%30a+abcdefghijklmnopqrstuv", 20)) + " ",
		"deep":    b64(b64(strings.Repeat("%0a+\\u0025abcdefghijklmnopqrs", 9))) + "%0a+\\n",
	} {
		body := []byte(strings.Repeat(unit, (1<<17)/len(unit)))
		err := l.Body("", body, 2<<20, true)
		s := search{List: l, left: effort(len(body))}
		if s.find(body, 0); s.left < -4*len(body) {
			t.Errorf("%s: %d bytes read past the limit", name, -s.left)
		}
		if name == "escapes" && !errors.Is(err, errTangled) {
			t.Errorf("%s passes: %v", name, err)
		}
	}
	// What is large and ordinary is not.
	noise := make([]byte, 1<<15)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(noise)
	source, err := os.ReadFile("values_test.go")
	if err != nil {
		t.Fatal(err)
	}
	own := strings.NewReplacer("zone-of-tests", "x", "server-one", "x", "Server-One", "x", "SERVER-one", "x", "k8s-7f3a", "x", "K8S-7F3A", "x", `\u00c9-vps`, "x").Replace(string(source))
	own = own[strings.Index(own, "func TestParse"):strings.Index(own, "func TestLatin")]
	var archive bytes.Buffer
	w := gzip.NewWriter(&archive)
	_, _ = w.Write(noise)
	_ = w.Close()
	for name, body := range map[string]string{
		"noise": string(noise), "an archive": archive.String(), "an archive sent as JSON": `{"message":"a%0Ab\n\u00e9","content":"` + b64(string(noise)) + `"}`,
		"source code": strings.Repeat(own, 1+(1<<15)/len(own)),
	} {
		s := search{List: l, left: effort(len(body))}
		s.find([]byte(body), 0)
		if times := (effort(len(body)) - s.left) / len(body); times > 40 { // whatever the size
			t.Errorf("%s: %d times its size are read", name, times)
		}
		if err := l.Body("", []byte(body), 20<<20, true); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// A value in the middle of it is still found, whatever its encoding.
		for way, encode := range ways {
			at := len(body) / 2
			if name == "an archive sent as JSON" {
				at = 5
			}
			if err := l.Body("", []byte(body[:at]+" "+encode("a line of text that names zone-of-tests, and goes on")+" "+body[at:]), 20<<20, true); err == nil {
				t.Errorf("%s: a value in it, encoded in %s, passes", name, way)
			}
		}
	}
	for _, body := range []string{strings.Repeat(`{"a":"b\n"},`, 20_000), wrap(b64(strings.Repeat("some code; ", 20_000))), url.QueryEscape(strings.Repeat("a b\n{c}", 20_000))} {
		if err := l.Body("", []byte(body), 2<<20, false); err != nil {
			t.Errorf("%.20q: %v", body, err)
		}
	}
}

func TestHolds(t *testing.T) {
	l := list(t)
	for text, want := range map[string]bool{"see zone-of-tests": true, b64("a SERVER-one.example"): true, "hello": false, "": false} {
		if l.Holds(text) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}

func TestExempt(t *testing.T) {
	l := list(t)
	for _, c := range []struct {
		sent string
		to   []string
		ok   bool
	}{
		{"server-one.example", []string{"cloudflare"}, true},
		{"server-one.example", []string{"other", "server-one.example"}, true},
		{b64("a SERVER-one.example"), []string{"cloudflare"}, true},
		{"server-one.example", []string{"ovh"}, false},
		{"server-one.example", nil, false},
		{"server-one.example zone-of-tests", []string{"cloudflare"}, false},
		{"zone-of-tests", []string{"cloudflare", ""}, false},
	} {
		if err := l.Check("url", []byte(c.sent), c.to...); (err == nil) != c.ok {
			t.Errorf("%s to %v: %v", c.sent, c.to, err)
		}
	}
}

func squeeze(t testing.TB, encoding, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser = gzip.NewWriter(&b)
	if encoding == "deflate" {
		w = zlib.NewWriter(&b)
	}
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestBody(t *testing.T) {
	l := list(t)
	member := func(h gzip.Header, text string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Header = h
		if _, err := io.WriteString(w, text); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	noise := strings.Repeat("\u00e9\u00ff", 1000)
	value := "it is zone-of-tests"
	twice := squeeze(t, "gzip", string(squeeze(t, "deflate", value)))
	for name, c := range map[string]struct {
		encoding string
		body     []byte
	}{
		"plain": {"", []byte(value)}, "gzip": {"gzip", squeeze(t, "gzip", value)}, "deflate": {"Deflate", squeeze(t, "deflate", value)},
		"twice": {"deflate, gzip", twice}, "not text": {"", []byte("\xff\x00" + value)}, "a wrong encoding": {"gzip", []byte(value)},
		"an unknown encoding": {"br", []byte(value)}, "cut": {"gzip", squeeze(t, "gzip", value+strings.Repeat(" and more", 50))[:60]},
	} {
		for _, allow := range []bool{false, true} {
			var f *Found
			if err := l.Body(c.encoding, c.body, 1000, allow); !errors.As(err, &f) {
				t.Errorf("%s, allow %v: %v", name, allow, err)
			}
		}
	}
	for name, c := range map[string]struct {
		encoding string
		body     []byte
	}{
		"not text": {"", []byte("\x89PNG\x00")}, "not UTF-8": {"", []byte("caf\xe9")}, "a wrong encoding": {"gzip", []byte("hello")},
		"an unknown encoding": {"zstd", []byte("hello")}, "too large": {"gzip", squeeze(t, "gzip", strings.Repeat("a", 5000))},
		"cut":              {"gzip", squeeze(t, "gzip", "hello")[:20]},
		"in gzip's header": {"gzip", member(gzip.Header{Extra: []byte(noise)}, "hello")}, "in its comments": {"gzip", bytes.Repeat(member(gzip.Header{Comment: noise[:800]}, "hello"), 3)},
		"in its names": {"gzip", bytes.Repeat(member(gzip.Header{Name: noise[:800]}, "hello"), 3)}, "in a later header": {"gzip", append(squeeze(t, "gzip", "hello"), member(gzip.Header{Extra: []byte(noise)}, "hello")...)},
		"in many headers": {"gzip", bytes.Repeat(member(gzip.Header{Name: "a name"}, ""), 100)}, "in many dates": {"gzip", bytes.Repeat(squeeze(t, "gzip", ""), 200)},
		"in gzip in gzip": {"gzip, gzip", squeeze(t, "gzip", string(bytes.Repeat(member(gzip.Header{Name: noise[:800]}, "hello"), 3)))},
		"more after gzip": {"gzip", append(squeeze(t, "gzip", "hello"), "more"...)}, "more after deflate": {"deflate", append(squeeze(t, "deflate", "hello"), "more"...)},
	} {
		var u *Unreadable
		if err := l.Body(c.encoding, c.body, 1000, false); !errors.As(err, &u) {
			t.Errorf("%s: %v", name, err)
		}
		if err := l.Body(c.encoding, c.body, 1000, true); err != nil {
			t.Errorf("%s, allowed: %v", name, err)
		}
	}
	for encoding, body := range map[string][]byte{
		"": []byte(`{"title":"\u00e9t\u00e9"}`), "identity": nil, "gzip": squeeze(t, "gzip", "hello"), "x-gzip": bytes.Repeat(member(gzip.Header{Name: "notes.txt"}, "hello"), 5), "deflate , gzip": squeeze(t, "gzip", string(squeeze(t, "deflate", "x"))),
	} {
		if err := l.Body(encoding, body, 1000, false); err != nil {
			t.Errorf("%q: %v", encoding, err)
		}
	}
}

// A file sent in base64 is refused like the file itself, and what only looks like one passes.
func TestPacked(t *testing.T) {
	l := list(t)
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same noise at each run
	noise := func(size int) string {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte(random.Uint32()) //nolint:gosec // its low bits
		}
		return string(b)
	}
	digests := func(encode func(string) string, size int) string {
		var lines strings.Builder
		for range 400 {
			lines.WriteString(encode(noise(size)) + "\n")
		}
		return lines.String()
	}
	archive := string(squeeze(t, "gzip", strings.Repeat("it is zone-of-tests, ", 50)))
	large := noise(5000)
	quoted, err := json.Marshal(map[string]string{"content": folded(b64(large))})
	if err != nil {
		t.Fatal(err)
	}
	mime := "--b\r\nContent-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\n"
	broken := func(s string, width int) string { // in lines of one length, as MIME and PEM do
		var lines strings.Builder
		for line := range slices.Chunk([]byte(s), width) {
			lines.Write(append(line, '\n'))
		}
		return lines.String()
	}
	zip := "PK\x03\x04" + noise(200_000)
	for name, body := range map[string]string{
		"a MIME part": mime + broken(b64(zip), 76) + "--b--\r\n", "a MIME part on one line": mime + b64(zip) + "\r\n--b--\r\n",
		"a small MIME part": mime + b64(archive), "a MIME part that is no archive": mime + broken(b64(large), 76), "that, on one line": mime + b64(large),
		"PEM": "-----BEGIN DATA-----\n" + broken(b64(large), 64) + "-----END DATA-----\n", "an archive in PEM": "-----BEGIN DATA-----\n" + broken(b64(archive), 64) + "-----END DATA-----\n",
		"begin-base64": "begin-base64 644 a.zip\n" + broken(b64(zip), 60) + "====\n", "after a word": "data\n" + b64(archive), "after a word, a large binary file": "data\n" + broken(b64(large), 76),
		"after a long line": "data\n" + strings.Repeat("Name", 25) + "\n" + broken(b64(large), 76), "after names, on lines": digests(b64url, 5) + broken(b64(large), 76),
		"after a text": "data\n" + broken(b64(strings.Repeat("some code", 1000)), 76) + "data\n" + broken(b64(large), 76),
		"an archive":   b64(archive), "in JSON": `{"blob":"` + b64(archive) + `"}`, "for a URL": `{"blob":"` + b64url(archive) + `"}`,
		"in a form": "blob=" + url.QueryEscape(b64(archive)), "in a data URL": "src=data:application/zip;base64," + b64("PK\x03\x04"+noise(40)),
		"a PDF": b64("%PDF-1.7\n" + noise(40)), "a large binary file": `{"a":"` + b64(large) + `"}`, "on several lines": folded(b64(large)), "on several lines, in JSON": string(quoted),
		"after names on lines": digests(b64url, 5) + `"` + b64(large) + `"`,
	} {
		var u *Unreadable
		if err := l.Body("", []byte(body), 1<<20, false); !errors.As(err, &u) {
			t.Errorf("%s: %v", name, err)
		}
		if err := l.Body("gzip", squeeze(t, "gzip", body+strings.Repeat(" and more", 500)), 1<<20, false); !errors.As(err, &u) { // more: or it would leave as it is
			t.Errorf("%s, compressed: %v", name, err)
		}
		if err := l.Body("", []byte(body), 1<<20, true); err != nil {
			t.Errorf("%s, allowed: %v", name, err)
		}
		var f *Found
		if err := l.Body("", []byte(body+" zone-of-tests"), 1<<20, false); !errors.As(err, &f) {
			t.Errorf("%s, with a value next to it: %v", name, err)
		}
	}
	var directories strings.Builder
	for i := range 200 {
		directories.WriteString("src/main/java/com/example/Project/" + strings.Repeat("Module", 4+i%7) + "\n")
	}
	for name, body := range map[string]string{
		"a signature": b64(noise(512)), "a certificate": "-----BEGIN CERTIFICATE-----\n" + folded(b64(noise(1500))) + "\n-----END CERTIFICATE-----\n", "an icon": b64("\x89PNG" + noise(2000)),
		"a large text": b64(strings.Repeat("some code; \u00e9 ", 1000)), "digests in hex": digests(func(s string) string { return fmt.Sprintf("%x", s) }, 32),
		"names, one on each line": digests(b64url, 15), "digests in hex, after a word": "Hashes\n" + digests(func(s string) string { return fmt.Sprintf("%x", s) }, 32),
		"a long name in the middle": digests(b64url, 15) + strings.Repeat("Name", 25) + "\n" + digests(b64url, 15), "a signature in a MIME part": mime + broken(b64(noise(512)), 76),
		"a large text in a MIME part": mime + broken(b64(strings.Repeat("some code; \u00e9 ", 1000)), 76) + "--b--\r\n",
		// No = at its end, and a last line as long as the others: the next one reads as more of it. Its lines cut the \u00e9 too.
		"a large text in full lines": mime + broken(b64(strings.Repeat("x\u00e9", 19*100)), 76) + "--b--\r\n",
		"directories":                "src\n" + directories.String(),
	} {
		if err := l.Body("", []byte(body), 1<<20, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A value is found whatever is around it, plain or encoded.
func FuzzCheck(f *testing.F) {
	f.Add("before ", " after", uint8(5))
	f.Add("\\", "%", uint8(1))
	f.Add("QUJ", "=\n", uint8(3))
	f.Add("\x00\x80\x00\\\\\\\x00", "\xe8\x03\x00\x00er", uint8(37))
	f.Add("\"C:\\", "\\", uint8(44))                                // JSON in JSON
	f.Add("\x01\aPTE", "="+strings.Repeat("\xe0", 2000), uint8(10)) // a short one, encoded twice in noise
	l := list(f)
	order := []func(string) string{same, percent, escaped, b64, b64url, wide, nested}
	f.Fuzz(func(t *testing.T, before, after string, way uint8) {
		// One more \ would make a plain \ of the first escape. The zeros between them are dropped, to read UTF-16: no JSON has
		// any, after a \ either.
		before = strings.TrimRight(before, "\\\x00")
		first, second := order[int(way)%len(order)], order[int(way)/len(order)%len(order)]
		if l.Check("body", []byte(before+after)) != nil {
			return
		}
		if err := l.Check("body", []byte(second(before+first("zone-of-tests")+after))); err == nil {
			t.Errorf("not found between %q and %q, encoded in way %d", before, after, way)
		}
	})
}

func BenchmarkCheck(b *testing.B) {
	var values strings.Builder
	for i := range 40 {
		fmt.Fprintf(&values, "made-up-value-%d\n", i)
	}
	l, err := Parse(strings.NewReader(values.String()))
	if err != nil {
		b.Fatal(err)
	}
	code := []byte(strings.Repeat("\tif err := l.Check(\"body\", []byte(sent)); err != nil { return err }\n", 14_000)) // 1 MB
	for name, sent := range map[string][]byte{"code": code, "base64": []byte(base64.StdEncoding.EncodeToString(code))} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(sent)))
			for b.Loop() {
				if err := l.Check("body", sent); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestHex(t *testing.T) {
	for in, want := range map[string]rune{"0000": 0, "09af": 0x9af, "09AF": 0x9af, "fFfF": 0xffff} {
		if got, ok := hex([]byte("x"+in), 1, 4); !ok || got != want {
			t.Errorf("%s: %x, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "123", "12g4", "+123", "-123", "1_23", "12@4", "12`4", " 123", "12\x104"} {
		if _, ok := hex([]byte(in), 0, 4); ok {
			t.Errorf("%q is read", in)
		}
	}
}

func TestSharedEffort(t *testing.T) {
	l, err := Parse(strings.NewReader("zone-of-tests\n"))
	if err != nil {
		t.Fatal(err)
	}
	part := []byte(strings.Repeat("a text ", 10_000))
	all := l.Effort(0) // a megabyte
	n := 0
	for ; n < 1000; n++ {
		if err := l.Part(all, part, false); err != nil {
			if !errors.Is(err, errLong) {
				t.Errorf("%v", err)
			}
			break
		}
	}
	if n < 2 || n > 1<<20/len(part) {
		t.Errorf("%d parts of %d bytes are checked", n, len(part))
	}
	var found *Found
	if err := l.Part(l.Effort(0), []byte("in zone-of-tests"), true); !errors.As(err, &found) {
		t.Errorf("a value in a part: %v", err)
	}
	if err := l.Part(l.Effort(0), []byte("\x00"), false); err == nil {
		t.Error("a part that cannot be read passes")
	}
}
