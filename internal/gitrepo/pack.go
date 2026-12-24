// SPDX-License-Identifier: AGPL-3.0-or-later

package gitrepo

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"slices"
	"strings"
)

const (
	idxHeader  = 8
	idxNames   = idxHeader + 256*4
	idxTrailer = 2 * hashLen
	hashLen    = len(Hash{})
)

// pack is a pack file with its index.
type pack struct {
	idx, data *os.File
	size      int64
	fanout    [256]uint32
	large     int64 // number of 64-bit offsets
}

func (p *pack) close() {
	_ = p.idx.Close()
	_ = p.data.Close()
}

// listPacks opens the packs on first use.
func (r *Repo) listPacks() error {
	if r.listed {
		return r.packsErr
	}
	r.listed = true
	r.packsErr = r.openPacks()
	return r.packsErr
}

func (r *Repo) openPacks() error {
	for _, dir := range []string{"objects", "objects/pack"} {
		fi, err := r.root.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrUnsupported, dir)
		}
	}
	d, err := r.root.Open("objects/pack")
	if err != nil {
		return err
	}
	defer d.Close()
	var names []string
	for {
		entries, err := d.ReadDir(1024)
		for _, e := range entries {
			if base, ok := strings.CutSuffix(e.Name(), ".idx"); ok && strings.HasPrefix(base, "pack-") {
				names = append(names, base)
			}
		}
		if len(names) > maxPacks {
			return fmt.Errorf("%w: more than %d packs", ErrLimit, maxPacks)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	slices.Sort(names)
	for _, base := range names {
		p, err := r.openPack("objects/pack/" + base)
		if err != nil {
			return err
		}
		r.packs = append(r.packs, p)
	}
	return nil
}

func (r *Repo) openPack(base string) (_ *pack, err error) {
	idx, idxSize, err := r.open(base + ".idx")
	if err != nil {
		return nil, err
	}
	data, size, err := r.open(base + ".pack")
	if err != nil {
		_ = idx.Close()
		return nil, err
	}
	p := &pack{idx: idx, data: data, size: size}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	var head [idxNames]byte
	if _, err := idx.ReadAt(head[:], 0); err != nil {
		return nil, fmt.Errorf("%w: pack index", ErrCorrupt)
	}
	if string(head[:4]) != "\xfftOc" || binary.BigEndian.Uint32(head[4:]) != 2 {
		return nil, fmt.Errorf("%w: pack index version", ErrUnsupported)
	}
	prev := uint32(0)
	for i := range p.fanout {
		p.fanout[i] = binary.BigEndian.Uint32(head[idxHeader+4*i:])
		if p.fanout[i] < prev {
			return nil, fmt.Errorf("%w: pack index order", ErrCorrupt)
		}
		prev = p.fanout[i]
	}
	rest := idxSize - int64(idxNames) - int64(idxTrailer) - int64(prev)*int64(hashLen+8)
	if rest < 0 || rest%8 != 0 {
		return nil, fmt.Errorf("%w: pack index size", ErrCorrupt)
	}
	p.large = rest / 8
	var magic [8]byte
	if _, err := data.ReadAt(magic[:], 0); err != nil || string(magic[:4]) != "PACK" {
		return nil, fmt.Errorf("%w: pack header", ErrCorrupt)
	}
	if v := binary.BigEndian.Uint32(magic[4:]); v != 2 && v != 3 {
		return nil, fmt.Errorf("%w: pack version", ErrUnsupported)
	}
	return p, nil
}

// find returns the offset of an object in the pack.
func (p *pack) find(h Hash) (int64, bool, error) {
	n := int64(p.fanout[255])
	lo, hi := int64(0), int64(p.fanout[h[0]])
	if h[0] > 0 {
		lo = int64(p.fanout[h[0]-1])
	}
	corrupt := fmt.Errorf("%w: pack index", ErrCorrupt)
	var name Hash
	for lo < hi {
		mid := (lo + hi) / 2
		if _, err := p.idx.ReadAt(name[:], int64(idxNames)+mid*int64(hashLen)); err != nil {
			return 0, false, corrupt
		}
		switch c := bytes.Compare(name[:], h[:]); {
		case c < 0:
			lo = mid + 1
		case c > 0:
			hi = mid
		default:
			var b [8]byte
			offsets := int64(idxNames) + n*int64(hashLen+4)
			if _, err := p.idx.ReadAt(b[:4], offsets+4*mid); err != nil {
				return 0, false, corrupt
			}
			off := int64(binary.BigEndian.Uint32(b[:4]))
			if off < 1<<31 {
				return off, true, nil
			}
			if off -= 1 << 31; off >= p.large {
				return 0, false, corrupt
			}
			if _, err := p.idx.ReadAt(b[:], offsets+4*n+8*off); err != nil {
				return 0, false, corrupt
			}
			v := binary.BigEndian.Uint64(b[:])
			if v > math.MaxInt64 {
				return 0, false, corrupt
			}
			return int64(v), true, nil // #nosec G115 -- checked above
		}
	}
	return 0, false, nil
}

func (r *Repo) packed(ctx context.Context, h Hash) (object, error) {
	if err := r.listPacks(); err != nil {
		return object{}, err
	}
	for _, p := range r.packs {
		off, ok, err := p.find(h)
		if err != nil {
			return object{}, err
		}
		if ok {
			return r.resolve(ctx, p, off)
		}
	}
	return object{}, ErrMissing
}

// resolve reads the object at an offset and applies its delta chain.
func (r *Repo) resolve(ctx context.Context, p *pack, off int64) (object, error) {
	type link struct {
		key   cacheKey
		delta []byte
	}
	var (
		chain []link
		held  int64
		obj   object
	)
	for {
		if err := ctx.Err(); err != nil {
			return object{}, err
		}
		key := cacheKey{p, off}
		if c, ok := r.cache[key]; ok {
			obj = c
			break
		}
		typ, data, base, err := r.entry(p, off)
		if err != nil {
			return object{}, err
		}
		if typ != typeOfs && typ != typeRef {
			obj = object{typ, data}
			r.remember(key, obj)
			break
		}
		// The deltas of a chain are held in memory together.
		held += int64(len(data))
		if len(chain) >= maxDeltaChain || held > r.maxObject {
			return object{}, fmt.Errorf("%w: delta chain", ErrLimit)
		}
		chain = append(chain, link{key, data})
		off = base
	}
	for _, l := range slices.Backward(chain) {
		size, err := deltaSize(obj.data, l.delta)
		if err != nil {
			return object{}, err
		}
		if err := r.spend(size); err != nil {
			return object{}, err
		}
		data, err := applyDelta(obj.data, l.delta, size)
		if err != nil {
			return object{}, err
		}
		obj = object{obj.typ, data}
		r.remember(l.key, obj)
	}
	return obj, nil
}

func (r *Repo) remember(k cacheKey, o object) {
	n := int64(len(o.data))
	if n > maxCacheEntry {
		return
	}
	if r.cacheSize += n; r.cacheSize > maxCache {
		clear(r.cache)
		r.cacheSize = n
	}
	r.cache[k] = o
}

// entry reads one pack entry. For a delta it returns the offset of the base.
func (r *Repo) entry(p *pack, off int64) (typ objType, data []byte, base int64, err error) {
	corrupt := fmt.Errorf("%w: pack entry", ErrCorrupt)
	end := p.size - int64(hashLen)
	if off < 12 || off >= end {
		return 0, nil, 0, corrupt
	}
	var buf [64]byte
	n, err := p.data.ReadAt(buf[:min(int64(len(buf)), end-off)], off)
	if err != nil {
		return 0, nil, 0, corrupt
	}
	head := buf[:n]
	i := 0
	next := func() (byte, bool) {
		if i >= len(head) {
			return 0, false
		}
		i++
		return head[i-1], true
	}
	c, _ := next()
	typ = objType(c >> 4 & 7)
	size := int64(c & 15)
	for shift := 4; c&0x80 != 0; shift += 7 {
		var ok bool
		if c, ok = next(); !ok || shift > 53 {
			return 0, nil, 0, corrupt
		}
		size |= int64(c&0x7f) << shift
	}
	switch typ {
	case typeCommit, typeTree, typeBlob, typeTag:
	case typeOfs:
		c, ok := next()
		dist := int64(c & 0x7f)
		for c&0x80 != 0 {
			if c, ok = next(); !ok || dist > off {
				return 0, nil, 0, corrupt
			}
			dist = (dist+1)<<7 | int64(c&0x7f)
		}
		if !ok || dist <= 0 || dist >= off {
			return 0, nil, 0, corrupt
		}
		base = off - dist
	case typeRef:
		if len(head)-i < hashLen {
			return 0, nil, 0, corrupt
		}
		var h Hash
		i += copy(h[:], head[i:])
		var ok bool
		if base, ok, err = p.find(h); err != nil {
			return 0, nil, 0, err
		} else if !ok {
			return 0, nil, 0, ErrMissing
		}
	default:
		return 0, nil, 0, corrupt
	}
	if err := r.spend(size); err != nil {
		return 0, nil, 0, err
	}
	start := off + int64(i)
	zr, err := zlib.NewReader(io.NewSectionReader(p.data, start, end-start))
	if err != nil {
		return 0, nil, 0, corrupt
	}
	defer zr.Close()
	data, err = readExactly(zr, size)
	return typ, data, base, err
}

var errDelta = fmt.Errorf("%w: delta", ErrCorrupt)

// deltaSize returns the size of the result of a delta.
func deltaSize(base, delta []byte) (int64, error) {
	src, n := binary.Uvarint(delta)
	if n <= 0 || src != uint64(len(base)) {
		return 0, errDelta
	}
	dst, m := binary.Uvarint(delta[n:])
	if m <= 0 || dst > math.MaxInt64 {
		return 0, errDelta
	}
	return int64(dst), nil // #nosec G115 -- checked above
}

// applyDelta builds an object of size bytes from its base.
func applyDelta(base, delta []byte, size int64) ([]byte, error) {
	for range 2 {
		_, n := binary.Uvarint(delta)
		if n <= 0 {
			return nil, errDelta
		}
		delta = delta[n:]
	}
	var out []byte
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		var piece []byte
		switch {
		case op&0x80 != 0:
			var arg [7]byte
			for i := range arg {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, errDelta
					}
					arg[i], delta = delta[0], delta[1:]
				}
			}
			from := int64(binary.LittleEndian.Uint32(arg[:4]))
			n := int64(arg[4]) | int64(arg[5])<<8 | int64(arg[6])<<16
			if n == 0 {
				n = 0x10000
			}
			if from+n > int64(len(base)) {
				return nil, errDelta
			}
			piece = base[from : from+n]
		case op != 0:
			if int(op) > len(delta) {
				return nil, errDelta
			}
			piece, delta = delta[:op], delta[op:]
		default:
			return nil, errDelta
		}
		if int64(len(out)+len(piece)) > size {
			return nil, errDelta
		}
		out = append(out, piece...)
	}
	if int64(len(out)) != size {
		return nil, errDelta
	}
	return out, nil
}
