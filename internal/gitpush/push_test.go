package gitpush

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	one = "1111111111111111111111111111111111111111"
	two = "2222222222222222222222222222222222222222"
	can = "\x00 report-status side-band-64k object-format=sha1 agent=git/2.55.0"
)

func line(text string) string { return fmt.Sprintf("%04x%s", len(text)+4, text) }

// git runs git in a folder, without any setting of this machine.
func git(t testing.TB, dir, input string, args ...string) string {
	t.Helper()
	c := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // the tests' own arguments
	c.Dir, c.Stdin = dir, strings.NewReader(input)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	var problem bytes.Buffer
	c.Stderr = &problem
	out, err := c.Output()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, &problem)
	}
	return string(out)
}

// history makes a repo whose files grow over a few commits, so that its pack holds changes against changes.
func history(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "", "init", "-q", "-b", "main")
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a test's content
	var text strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&text, "line %d %x\n", i, random.Uint64())
	}
	for i := range 12 {
		fmt.Fprintf(&text, "more %d\n", i)
		for name, content := range map[string]string{"grows.txt": text.String(), fmt.Sprintf("folder/été %d.txt", i): fmt.Sprint(i), "empty": ""} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		git(t, dir, "", "-c", "core.autocrlf=false", "add", ".")
		git(t, dir, "", "commit", "-q", "-m", fmt.Sprintf("Commit %d", i))
	}
	git(t, dir, "", "tag", "-a", "v1", "-m", "The tag's text")
	return dir
}

func pack(t testing.TB, dir string, args ...string) string {
	t.Helper()
	return git(t, dir, "HEAD\nv1\n", append([]string{"pack-objects", "--revs", "--stdout", "-q"}, args...)...)
}

func TestObjectsAsGitReadsThem(t *testing.T) {
	dir := history(t)
	var want []string
	for id := range strings.FieldsSeq(git(t, dir, "", "cat-file", "--batch-all-objects", "--batch-check=%(objectname)")) {
		kind := strings.TrimSpace(git(t, dir, "", "cat-file", "-t", id))
		if kind == "tree" {
			names := strings.ReplaceAll(git(t, dir, "", "ls-tree", "-z", "--name-only", id), "\x00", "\n")
			want = append(want, "file names:"+names)
			continue
		}
		if kind == "blob" {
			kind = "file"
		}
		want = append(want, kind+":"+git(t, dir, "", "cat-file", "-p", id))
	}
	slices.Sort(want)
	sent := pack(t, dir, "--delta-base-offset")
	p, err := Read([]byte(line(None+" "+one+" refs/heads/a"+can) + "0000" + sent))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := p.Objects(100<<20, func(what string, content []byte) error {
		got = append(got, what+":"+string(content))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%d objects read, %d with git", len(got), len(want))
	}
	if len(sent) > 200_000 {
		t.Errorf("the pack holds no change against another object: %d bytes", len(sent))
	}

	// Too large, in all or at one time, and an error of the caller's.
	for _, limit := range []int64{0, 1000, 500_000} {
		if err := p.Objects(limit, func(string, []byte) error { return nil }); !errors.Is(err, errLarge) {
			t.Errorf("a limit of %d: %v", limit, err)
		}
	}
	stop := errors.New("stop")
	for n := range len(got) {
		if err := p.Objects(100<<20, func(string, []byte) error {
			if n--; n < 0 {
				return stop
			}
			return nil
		}); !errors.Is(err, stop) {
			t.Fatalf("an error is lost: %v", err)
		}
	}
	// git's changes that name their base by its id are for the objects only the server has.
	p.pack = []byte(pack(t, dir))
	if err := p.Objects(100<<20, func(string, []byte) error { return nil }); !errors.Is(err, errThin) {
		t.Errorf("a base named by its id: %v", err)
	}
}

func TestRead(t *testing.T) {
	first := line(one + " " + two + " refs/heads/bot/dev-1/a" + can)
	for name, c := range map[string]struct {
		body string
		refs []string
	}{
		"a try":                       {"0000", nil},
		"one branch":                  {first + "0000PACK", []string{"refs/heads/bot/dev-1/a"}},
		"several":                     {first + line(None+" "+two+" refs/tags/v1\n") + "0000PACK", []string{"refs/heads/bot/dev-1/a", "refs/tags/v1"}},
		"a deletion":                  {line(one+" "+None+" refs/heads/a"+can) + "0000", []string{"refs/heads/a"}},
		"from a shallow clone":        {line("shallow "+one) + first + "0000PACK", []string{"refs/heads/bot/dev-1/a"}},
		"a name that is not ASCII":    {line(None+" "+two+" refs/heads/été"+can) + "0000PACK", []string{"refs/heads/été"}},
		"empty":                       {"", nil},
		"no end":                      {first, nil},
		"cut":                         {first[:50], nil},
		"a length that is not one":    {"00zz", nil},
		"a length with a sign":        {"+0000000", nil},
		"a length of 1":               {"0001" + "0000", nil},
		"a length of 4":               {"0004" + "0000", nil},
		"no pack":                     {first + "0000", nil},
		"a pack for a deletion":       {line(one+" "+None+" refs/heads/a"+can) + "0000PACK", nil},
		"a pack for nothing":          {"0000PACK", nil},
		"no capabilities":             {line(one+" "+two+" refs/heads/a") + "0000PACK", nil},
		"capabilities on the second":  {first + line(None+" "+two+" refs/heads/b"+can) + "0000PACK", nil},
		"capabilities, shallow":       {line("shallow "+one+"\x00x") + first + "0000PACK", nil},
		"a space in a name":           {line(one+" "+two+" refs/heads/a refs/heads/b"+can) + "0000PACK", nil},
		"a line break in a name":      {line(one+" "+two+" refs/heads/a\nb"+can) + "0000PACK", nil},
		"no refs/":                    {line(one+" "+two+" HEAD"+can) + "0000PACK", nil},
		"an id in capital letters":    {line(strings.Repeat("A", 40)+" "+two+" refs/heads/a"+can) + "0000PACK", nil},
		"options":                     {line(one+" "+two+" refs/heads/a"+can+" push-options") + "0000PACK", nil},
		"a signed push":               {line("push-cert\x00"+can) + "0000PACK", nil},
		"options, with a value":       {line(one+" "+two+" refs/heads/a"+can+" push-options=1") + "0000PACK", nil},
		"a signed push's capability":  {line(one+" "+two+" refs/heads/a"+can+" push-cert=1") + "0000PACK", nil},
		"another kind of ids":         {line(one+" "+two+" refs/heads/a\x00object-format=sha256") + "0000PACK", nil},
		"a word that is no command":   {line("hello"+can) + "0000PACK", nil},
		"two spaces":                  {line(one+"  "+two+" refs/heads/a"+can) + "0000PACK", nil},
		"a second NUL in the command": {line(one+" "+two+" refs/heads/a\x00\x00push-options") + "0000PACK", []string{"refs/heads/a"}},
	} {
		p, err := Read([]byte(c.body))
		if (err == nil) != (c.refs != nil || c.body == "0000") {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		var refs []string
		for _, one := range p.Commands {
			refs = append(refs, one.Ref)
		}
		if !slices.Equal(refs, c.refs) || string(p.Head)+string(p.pack) != c.body {
			t.Errorf("%s: %q, %q", name, refs, p.Head)
		}
	}
}

// packed writes a pack by hand: each object is its type, its size, what follows them and its bytes, compressed here.
type packed struct {
	kind    int
	size    int
	between []byte
	content string
}

func squeeze(content string) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write([]byte(content))
	_ = w.Close()
	return b.Bytes()
}

// far writes how far back an object's base starts, as git does.
func far(n int) []byte {
	b := []byte{byte(n & 0x7f)}
	for n >>= 7; n > 0; n >>= 7 {
		n--
		b = slices.Insert(b, 0, 0x80|byte(n&0x7f))
	}
	return b
}

// write makes a pack. A change that does not say how far its base is has the object before it.
func write(count int, objects ...packed) []byte {
	b := binary.BigEndian.AppendUint32([]byte("PACK\x00\x00\x00\x02"), uint32(count)) //nolint:gosec // a test's count
	before := 0
	for _, o := range objects {
		start := len(b)
		if o.kind == ofsDelta && o.between == nil {
			o.between = far(start - before)
		}
		before = start
		first, rest := byte(o.kind<<4|o.size&15), o.size>>4 //nolint:gosec // a test's sizes
		for rest > 0 {
			b, first, rest = append(b, first|0x80), byte(rest&0x7f), rest>>7
		}
		b = append(append(append(b, first), o.between...), squeeze(o.content)...)
	}
	return append(b, make([]byte, trailer)...)
}

func TestHostilePacks(t *testing.T) {
	base := packed{blob, 4, nil, "abcd"}
	back := byte(1 + len(squeeze("abcd"))) //nolint:gosec // from the object after base to base
	change := func(delta string) packed { return packed{ofsDelta, len(delta), []byte{back}, delta} }
	long := write(1, packed{blob, 20, nil, "abcd"})
	for name, c := range map[string]struct {
		pack []byte
		want error // nil when it is read
	}{
		"a file":                         {write(1, base), nil},
		"a change":                       {write(2, base, change("\x04\x05\x90\x04\x01e")), nil},
		"a change that copies 64 KB":     {write(2, packed{blob, 1 << 16, nil, strings.Repeat("a", 1<<16)}, packed{ofsDelta, 7, nil, "\x80\x80\x04\x80\x80\x04\x80"}), nil},
		"nothing in it":                  {write(0), nil},
		"no pack":                        {[]byte("PACK"), errBroken},
		"another version":                {bytes.Replace(write(1, base), []byte{0, 0, 0, 2}, []byte{0, 0, 0, 3}, 1), errBroken},
		"fewer than it says":             {write(2, base), errBroken},
		"more than it says":              {write(1, base, base), errBroken},
		"far more than there are":        {write(maxObjects+1, base), errLarge},
		"larger than it says":            {write(1, packed{blob, 3, nil, "abcd"}), errBroken},
		"smaller than it says":           {long, errBroken},
		"huge, it says":                  {write(1, packed{blob, 1 << 40, nil, "abcd"}), errObject},
		"a type that is not one":         {write(1, packed{5, 4, nil, "abcd"}), errBroken},
		"type zero":                      {write(1, packed{0, 4, nil, "abcd"}), errBroken},
		"not compressed":                 {append(append([]byte("PACK\x00\x00\x00\x02\x00\x00\x00\x01\x34"), "abcdefgh"...), make([]byte, trailer)...), errBroken},
		"a base by its id":               {write(2, base, packed{refDelta, 6, make([]byte, 20), "\x04\x05\x90\x04\x01e"}), errThin},
		"a base that is not there":       {write(2, base, packed{ofsDelta, 6, []byte{back - 1}, "\x04\x05\x90\x04\x01e"}), errBroken},
		"its own base":                   {write(2, base, packed{ofsDelta, 6, []byte{0}, "\x04\x05\x90\x04\x01e"}), errBroken},
		"a base before the pack":         {write(2, base, packed{ofsDelta, 6, []byte{0xff, 0xff, 0x7f}, "\x04\x05\x90\x04\x01e"}), errBroken},
		"a change of another size":       {write(2, base, change("\x05\x05\x90\x04\x01e")), errBroken},
		"a change to another size":       {write(2, base, change("\x04\x06\x90\x04\x01e")), errBroken},
		"a change to a smaller one":      {write(2, base, change("\x04\x04\x90\x04\x01e")), errBroken},
		"a change to a huge one":         {write(2, base, change("\x04\xff\xff\xff\xff\xff\xff\x01\x90\x04")), errObject},
		"a copy past the end":            {write(2, base, change("\x04\x05\x90\x05")), errBroken},
		"a copy from past the end":       {write(2, base, change("\x04\x01\x91\x04\x01")), errBroken},
		"a copy of 64 KB":                {write(2, base, change("\x04\x05\x80")), errBroken},
		"a change cut in a copy":         {write(2, base, change("\x04\x05\x90")), errBroken},
		"a change cut in new bytes":      {write(2, base, change("\x04\x05\x05e")), errBroken},
		"a change with a reserved step":  {write(2, base, change("\x04\x05\x00")), errBroken},
		"an empty change":                {write(2, base, change("")), errBroken},
		"a folder that is not one":       {write(1, packed{tree, 4, nil, "abcd"}), errBroken},
		"a folder cut in an id":          {write(1, packed{tree, 10, nil, "100644 a\x00b"}), errBroken},
		"bytes after the last object":    {append(write(1, base), "more"...), errBroken},
		"compressed bytes after its own": {bytes.Replace(write(1, base), squeeze("abcd"), append(squeeze("abcd"), "hidden"...), 1), errBroken},
	} {
		p := &Push{pack: c.pack}
		if err := p.Objects(1<<20, func(string, []byte) error { return nil }); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What a chain of changes keeps in memory.
	size := 19 << 20
	text := strings.Repeat("a", size)
	copied := string(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(size)), uint64(size)))
	for from := 0; from < size; from += 0xffffff {
		piece := min(size-from, 0xffffff)
		copied += string([]byte{0xff, byte(from), byte(from >> 8), byte(from >> 16), byte(from >> 24), byte(piece), byte(piece >> 8), byte(piece >> 16)}) //nolint:gosec // cut in bytes
	}
	for length, want := range map[int]error{7: nil, 8: errLarge} {
		chain := []packed{{blob, size, nil, text}}
		for len(chain) < length {
			chain = append(chain, packed{ofsDelta, len(copied), nil, copied})
		}
		if err := (&Push{pack: write(length, chain...)}).Objects(1<<30, func(string, []byte) error { return nil }); !errors.Is(err, want) {
			t.Errorf("a chain of %d: %v", length, err)
		}
	}
	// A small pack that grows: each change doubles the last one.
	objects := []packed{{blob, 1 << 10, nil, strings.Repeat("a", 1<<10)}}
	for size := uint32(1 << 10); size <= maxObject; size *= 2 {
		var piece [4]byte
		binary.LittleEndian.PutUint32(piece[:], size)
		delta := string(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(size)), uint64(size)*2)) + strings.Repeat("\xf0"+string(piece[:3]), 2)
		objects = append(objects, packed{ofsDelta, len(delta), nil, delta})
	}
	if err := (&Push{pack: write(len(objects), objects...)}).Objects(1<<30, func(string, []byte) error { return nil }); !errors.Is(err, errObject) {
		t.Errorf("a pack that grows: %v", err)
	}
	if err := (&Push{pack: write(len(objects)-1, objects[:len(objects)-1]...)}).Objects(1<<30, func(string, []byte) error { return nil }); err != nil {
		t.Errorf("a pack that grows less: %v", err)
	}
	if err := (&Push{pack: write(len(objects)-1, objects[:len(objects)-1]...)}).Objects(30<<20, func(string, []byte) error { return nil }); !errors.Is(err, errLarge) {
		t.Errorf("a pack that grows, over the limit in all: %v", err)
	}
	// A submodule's commit is a text that its sender chose.
	id := "\xde\xad\xbe\xef0123456789abcdef"
	var folder, want, names string
	for _, mode := range []string{"160000", "0160000", "160001", "1", "0", "", "777", "50000", "100600", "4160000", "100644x"} { // git takes any it does not know for one
		folder += mode + " other\x00" + id
		want += "other\ndeadbeef30313233343536373839616263646566\n"
	}
	for _, mode := range []string{"100644", "100755", "100664", "120000", "40000", "040000"} {
		folder += mode + " file\x00" + id
		want += "file\n"
	}
	if err := (&Push{pack: write(1, packed{tree, len(folder), nil, folder})}).Objects(1<<20, func(_ string, content []byte) error { names = string(content); return nil }); err != nil || names != want {
		t.Errorf("a folder: %q %v", names, err)
	}
}

func TestRefusal(t *testing.T) {
	const a, b = one + " " + two + " refs/heads/a", one + " " + two + " refs/heads/b"
	report := line("unpack ok\n") + line("ng refs/heads/a no: why\n") + line("ng refs/heads/b no: why\n") + "0000"
	for can, want := range map[string]string{
		"report-status": report, "report-status-v2 side-band-64k": line("\x01"+report) + "0000", "atomic": "", "report-status side-band-64k": line("\x01"+report) + "0000",
	} {
		p, err := Read([]byte(line(a+"\x00"+can) + line(b) + "0000PACK"))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(p.Refusal("no:\nwhy")); got != want {
			t.Errorf("%s: %q", can, got)
		}
	}
}

func TestWithoutThin(t *testing.T) {
	service := line("# service=git-receive-pack\n") + "0000"
	for name, c := range map[string]struct{ from, to string }{
		"a repo":        {service + line(one+" refs/heads/main\x00report-status push-options atomic push-cert=x ofs-delta\n") + "more", service + line(one+" refs/heads/main\x00no-thin report-status atomic ofs-delta\n")},
		"an empty repo": {service + line(None+" capabilities^{}\x00") + "0000", service + line(None+" capabilities^{}\x00no-thin\n")},
		"said already":  {service + line(one+" refs/heads/main\x00no-thin"), service + line(one+" refs/heads/main\x00no-thin\n")},
		"a fetch":       {line("# service=git-upload-pack\n") + "0000" + line(one+" HEAD\x00thin-pack"), ""},
		"a page":        {"<html>", ""},
		"no capability": {service + line(one+" refs/heads/main"), ""},
		"no branch":     {service + "0000", ""},
		"cut":           {service + "00ff", ""},
	} {
		got, read, err := WithoutThin([]byte(c.from))
		if (err == nil) != (c.to != "") || string(got) != c.to {
			t.Errorf("%s: %q %v", name, got, err)
		}
		if name == "a repo" && c.from[read:] != "more" {
			t.Errorf("the rest of the answer is %q", c.from[read:])
		}
	}
}

func FuzzPush(f *testing.F) {
	head := line(None+" "+one+" refs/heads/a"+can) + "0000"
	f.Add([]byte(head + pack(f, history(f), "--delta-base-offset")))
	f.Add(append([]byte(head), write(2, packed{blob, 4, nil, "abcd"}, packed{ofsDelta, 6, nil, "\x04\x05\x90\x04\x01e"})...))
	f.Add([]byte(line("shallow "+one) + line(one+" "+None+" refs/heads/a"+can) + "0000"))
	f.Fuzz(func(t *testing.T, body []byte) {
		p, err := Read(body)
		if err != nil {
			return
		}
		const limit = 1 << 20
		all := 0
		if err := p.Objects(limit, func(_ string, content []byte) error { all += len(content); return nil }); err == nil && all > limit {
			t.Errorf("%d bytes unpacked", all)
		}
		for _, c := range p.Commands {
			if !bytes.Contains(p.Head, []byte(c.Ref)) || !strings.HasPrefix(c.Ref, "refs/") {
				t.Errorf("%q was not sent", c.Ref)
			}
		}
	})
}
