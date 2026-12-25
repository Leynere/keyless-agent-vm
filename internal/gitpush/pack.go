package gitpush

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
)

const (
	maxObjects = 500_000 // in a pack: this project's whole history has a few thousand
	trailer    = 20      // bytes of the checksum at a pack's end
	maxChain   = 4095    // changes one on another: git's own limit

	maxObject = 20 << 20  // bytes of one object: checking it takes many times its size in memory
	maxHeld   = 128 << 20 // bytes of the objects that a chain of changes keeps in memory
)

// The types of a pack's objects, as git numbers them.
const (
	commit = 1 + iota
	tree
	blob
	tag
	_
	ofsDelta
	refDelta
)

var names = map[int]string{commit: "commit", tree: "file names", blob: "file", tag: "tag"}

var (
	errBroken = errors.New("this push holds a pack that cannot be read")
	errLarge  = errors.New("this push is too large to be checked once unpacked: push fewer commits at a time")
	errObject = errors.New("this push holds a file over 20 MB, which is too large to be checked")
	errThin   = errors.New("this push holds changes against objects that only the server has, which cannot be checked: run git push again, with --no-thin")
)

type object struct {
	kind  int
	size  int64
	data  int   // where its compressed bytes start
	based []int // the objects that are changes against this one
}

type reader struct {
	pack    []byte
	objects []object
	left    int64 // bytes that may still be unpacked
	each    func(what string, content []byte) error
	zlib    io.ReadCloser
}

// Objects gives each object of the pack: the text of a commit or a tag, the content of a file, the names in a folder. It
// stops at the first error of each, or when more than limit bytes were unpacked.
func (p *Push) Objects(limit int64, each func(what string, content []byte) error) error {
	if len(p.pack) == 0 {
		return nil
	}
	const header = 12
	if len(p.pack) < header+trailer || string(p.pack[:4]) != "PACK" || binary.BigEndian.Uint32(p.pack[4:]) != 2 {
		return errBroken
	}
	r := &reader{pack: p.pack[:len(p.pack)-trailer], left: limit, each: each}
	count := binary.BigEndian.Uint32(p.pack[8:])
	if count > maxObjects {
		return errLarge
	}
	at, starts := header, make(map[int]int, min(count, 1024)) // where each object starts, for the changes against it
	for i := range int(count) {
		start := at
		o, base, err := r.head(&at)
		if err != nil {
			return err
		}
		content, used, err := r.inflate(o)
		if err != nil {
			return err
		}
		at += used
		if o.kind == ofsDelta {
			against, ok := starts[base] // not itself: it is not there yet
			if !ok {
				return errBroken
			}
			r.objects[against].based = append(r.objects[against].based, i)
		} else if err := r.give(o.kind, content); err != nil {
			return err
		}
		starts[start] = i
		r.objects = append(r.objects, o)
	}
	if at != len(r.pack) {
		return errBroken
	}
	for _, o := range r.objects {
		if o.kind == ofsDelta || len(o.based) == 0 {
			continue
		}
		content, _, err := r.inflate(o)
		if err != nil {
			return err
		}
		if err := r.follow(o.based, o.kind, content, 0, 0); err != nil {
			return err
		}
	}
	return nil
}

// follow makes the objects that are changes against base, one branch at a time: only the ones it comes from are in memory.
func (r *reader) follow(based []int, kind int, base []byte, depth int, held int64) error {
	held += int64(len(base))
	switch {
	case len(based) == 0:
		return nil
	case depth == maxChain:
		return errBroken
	case held > maxHeld:
		return errLarge
	}
	for _, i := range based {
		delta, _, err := r.inflate(r.objects[i])
		if err != nil {
			return err
		}
		content, err := r.apply(base, delta)
		if err != nil {
			return err
		}
		if err := r.give(kind, content); err != nil {
			return err
		}
		if err := r.follow(r.objects[i].based, kind, content, depth+1, held+int64(len(delta))); err != nil {
			return err
		}
	}
	return nil
}

// head reads what comes before an object's compressed bytes: its type, its size, and where the object it is based on starts.
func (r *reader) head(at *int) (o object, base int, err error) {
	start := *at
	next := func() (byte, error) {
		if *at >= len(r.pack) {
			return 0, errBroken
		}
		*at++
		return r.pack[*at-1], nil
	}
	b, err := next()
	if err != nil {
		return o, 0, err
	}
	o.kind, o.size = int(b>>4&7), int64(b&15)
	for shift := 4; b&0x80 != 0; shift += 7 {
		if b, err = next(); err != nil {
			return o, 0, err
		}
		if shift > 40 {
			return o, 0, errLarge
		}
		o.size |= int64(b&0x7f) << shift
	}
	switch o.kind {
	case commit, tree, blob, tag:
	case refDelta:
		return o, 0, errThin
	case ofsDelta:
		if b, err = next(); err != nil {
			return o, 0, err
		}
		back := int(b & 0x7f)
		for b&0x80 != 0 {
			if b, err = next(); err != nil {
				return o, 0, err
			}
			if back = (back+1)<<7 | int(b&0x7f); back > start {
				return o, 0, errBroken
			}
		}
		base = start - back
	default:
		return o, 0, errBroken
	}
	o.data = *at
	return o, base, nil
}

func (r *reader) take(size int64) error {
	if size > maxObject {
		return errObject
	}
	if size < 0 || size > r.left {
		return errLarge
	}
	r.left -= size
	return nil
}

// inflate gives an object's bytes, which must be as many as it says, and how many it takes in the pack.
func (r *reader) inflate(o object) (content []byte, used int, err error) {
	if err := r.take(o.size); err != nil {
		return nil, 0, err
	}
	from := bytes.NewReader(r.pack[o.data:])
	all := from.Len()
	if r.zlib == nil {
		r.zlib, err = zlib.NewReader(from)
	} else {
		err = r.zlib.(zlib.Resetter).Reset(from, nil)
	}
	if err != nil {
		r.zlib = nil
		return nil, 0, errBroken
	}
	// No room is made for a size that is only claimed: bytes.Buffer grows with what comes.
	var b bytes.Buffer
	b.Grow(int(min(o.size, 64<<10) + bytes.MinRead))
	n, err := b.ReadFrom(io.LimitReader(r.zlib, o.size+1))
	if err != nil || n != o.size {
		return nil, 0, errBroken
	}
	return b.Bytes(), all - from.Len(), nil
}

// apply makes an object from the one it is based on: pieces of it, and new bytes.
func (r *reader) apply(base, delta []byte) ([]byte, error) {
	from, n := binary.Uvarint(delta)
	if n <= 0 || from != uint64(len(base)) {
		return nil, errBroken
	}
	delta = delta[n:]
	size, n := binary.Uvarint(delta)
	if n <= 0 {
		return nil, errBroken
	}
	delta = delta[n:]
	if err := r.take(int64(min(size, maxObject+1))); err != nil {
		return nil, err
	}
	content := make([]byte, 0, min(size, 1<<20))
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		if op&0x80 == 0 {
			if op == 0 || int(op) > len(delta) {
				return nil, errBroken
			}
			content, delta = append(content, delta[:op]...), delta[op:]
		} else {
			var piece [7]byte // the offset's four bytes, then the size's three
			for i := range piece {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, errBroken
					}
					piece[i], delta = delta[0], delta[1:]
				}
			}
			start := uint64(binary.LittleEndian.Uint32(piece[:4]))
			length := uint64(piece[4]) | uint64(piece[5])<<8 | uint64(piece[6])<<16
			if length == 0 {
				length = 1 << 16
			}
			if start+length > uint64(len(base)) {
				return nil, errBroken
			}
			content = append(content, base[start:start+length]...)
		}
		if uint64(len(content)) > size {
			return nil, errBroken
		}
	}
	if uint64(len(content)) != size {
		return nil, errBroken
	}
	return content, nil
}

func (r *reader) give(kind int, content []byte) error {
	if kind == tree {
		var err error
		if content, err = inFolder(content); err != nil {
			return err
		}
	}
	return r.each(names[kind], content)
}

// inFolder gives the names in a folder, one on each line, and the commits of other repos (submodules). Each entry is a mode, a space, a name, a zero and 20 bytes.
func inFolder(b []byte) ([]byte, error) {
	var all []byte
	for len(b) > 0 {
		entry, rest, ok := bytes.Cut(b, []byte{0})
		mode, name, named := bytes.Cut(entry, []byte(" "))
		if !ok || !named || len(rest) < 20 {
			return nil, errBroken
		}
		all = append(append(all, name...), '\n')
		switch string(bytes.TrimLeft(mode, "0")) {
		case "100644", "100755", "100664", "120000", "40000": // the id of a file, a link or a folder, which git computes
		default: // another repo's commit, which its sender chooses and GitHub shows: git takes any mode it does not know for one
			all = append(hex.AppendEncode(all, rest[:20]), '\n')
		}
		b = rest[20:]
	}
	return all, nil
}
