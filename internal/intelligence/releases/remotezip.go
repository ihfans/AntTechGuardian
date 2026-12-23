// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"archive/zip"
	"bufio"
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

const (
	// zipTail is how much of the end of an archive is fetched at once; it
	// holds the whole directory of a crates.io dump (about 2 KiB).
	zipTail = 64 << 10
	// maxZipSize, maxZipFile and maxZipFiles bound the archive, one
	// decompressed file, and the number of files.
	maxZipSize  = 16 << 30
	maxZipFile  = 32 << 30
	maxZipFiles = 1000
	// maxZipReads bounds the small reads outside of the tail.
	maxZipReads = 64
	// maxResumes bounds how often one file is continued after the
	// connection broke.
	maxResumes = 20
	// stallTimeout is how long a download may make no progress before the
	// connection is given up and the download continued on a new one.
	stallTimeout = time.Minute
)

// errChanged means the archive was replaced while it was being read.
var errChanged = errors.New("the file was replaced during the download")

// remoteZip reads single files of a zip archive over HTTP range requests.
// All requests must be answered from the same version of the archive, as
// told by its ETag.
type remoteZip struct {
	ctx    context.Context //nolint:containedctx // lives for one Next call; io.ReaderAt has no context
	client *inet.Client
	url    string
	stall  time.Duration
	// onRead, if set, is told about every chunk received.
	onRead func(n int)

	etag  string
	size  int64
	tail  []byte
	reads int
	files map[string]*zip.File
}

// openRemoteZip fetches the directory of the archive.
func openRemoteZip(ctx context.Context, client *inet.Client, url string, stall time.Duration, onRead func(int)) (*remoteZip, error) {
	z := &remoteZip{ctx: ctx, client: client, url: url, stall: stall, onRead: onRead}
	err := client.Retry(ctx, "zip directory", func() error {
		resp, err := z.request(ctx, fmt.Sprintf("bytes=-%d", zipTail))
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		first, last, total, err := contentRange(resp)
		if err != nil {
			return err
		}
		if total > maxZipSize {
			return fmt.Errorf("%w: archive of %d bytes, larger than %d", ErrFeed, total, int64(maxZipSize))
		}
		if last != total-1 || last-first+1 != min(total, zipTail) {
			return fmt.Errorf("%w: wrong range %q", ErrFeed, resp.Header.Get("Content-Range"))
		}
		// A weak or missing ETag cannot tell two versions apart.
		etag := resp.Header.Get("ETag")
		if len(etag) < 3 || etag[0] != '"' {
			return fmt.Errorf("%w: no strong ETag (%q)", ErrFeed, truncate(etag, 80))
		}
		buf := make([]byte, last-first+1)
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			return inet.Transient(fmt.Errorf("read zip directory: %w", err))
		}
		z.etag, z.size, z.tail = etag, total, buf
		z.received(len(buf))
		return nil
	})
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(z, z.size)
	if err != nil {
		return nil, badZip(err)
	}
	if len(zr.File) > maxZipFiles {
		return nil, fmt.Errorf("%w: more than %d files in the archive", ErrFeed, maxZipFiles)
	}
	z.files = make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		if z.files[f.Name] != nil {
			return nil, fmt.Errorf("%w: file %q is in the archive twice", ErrFeed, truncate(f.Name, 80))
		}
		z.files[f.Name] = f
	}
	return z, nil
}

// badZip keeps errors that say what went wrong with the connection, and
// makes every other one an [ErrFeed].
func badZip(err error) error {
	for _, keep := range []error{ErrNetwork, ErrFeed, errChanged, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, keep) {
			return err
		}
	}
	return fmt.Errorf("%w: %w", ErrFeed, err)
}

func (z *remoteZip) received(n int) {
	if z.onRead != nil && n > 0 {
		z.onRead(n)
	}
}

func (z *remoteZip) request(ctx context.Context, rng string) (*http.Response, error) {
	return z.client.Open(ctx, inet.Request{URL: z.url, Header: http.Header{"Range": {rng}}, Partial: true})
}

func contentRange(resp *http.Response) (first, last, total int64, err error) {
	v := resp.Header.Get("Content-Range")
	if _, err := fmt.Sscanf(v, "bytes %d-%d/%d", &first, &last, &total); err != nil || first < 0 || last < first || total <= last {
		return 0, 0, 0, fmt.Errorf("%w: invalid Content-Range %q", ErrFeed, truncate(v, 80))
	}
	return first, last, total, nil
}

// open requests n bytes at off of the version of the archive that was
// opened.
func (z *remoteZip) open(ctx context.Context, off, n int64) (io.ReadCloser, error) {
	resp, err := z.request(ctx, fmt.Sprintf("bytes=%d-%d", off, off+n-1))
	if err != nil {
		var se *inet.StatusError
		if errors.As(err, &se) && se.Status == http.StatusRequestedRangeNotSatisfiable {
			return nil, errChanged // it has become shorter
		}
		return nil, err
	}
	first, last, total, err := contentRange(resp)
	switch {
	case err != nil:
	case resp.Header.Get("ETag") != z.etag || total != z.size:
		err = errChanged
	case first != off || last != off+n-1:
		err = fmt.Errorf("%w: wrong range %q", ErrFeed, resp.Header.Get("Content-Range"))
	}
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	return resp.Body, nil
}

// ReadAt implements [io.ReaderAt] for the archive's own structures: the
// directory, served from the tail, and the small headers of the files.
func (z *remoteZip) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= z.size {
		return 0, io.EOF
	}
	n := min(int64(len(p)), z.size-off)
	if start := z.size - int64(len(z.tail)); off >= start {
		copy(p, z.tail[off-start:])
	} else {
		if z.reads++; z.reads > maxZipReads || n > zipTail {
			return 0, fmt.Errorf("%w: the directory of the archive is too large", ErrFeed)
		}
		s := z.stream(off, n)
		defer s.Close()
		if k, err := io.ReadFull(s, p[:n]); err != nil {
			return k, err
		}
	}
	if n < int64(len(p)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

// rangeStream reads a range of the archive and continues it on a new
// connection when one breaks or stalls.
type rangeStream struct {
	z         *remoteZip
	off, left int64
	resumes   int
	body      io.ReadCloser
	cancel    context.CancelFunc
	watchdog  *time.Timer
}

func (z *remoteZip) stream(off, n int64) *rangeStream { return &rangeStream{z: z, off: off, left: n} }

func (s *rangeStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if s.left == 0 {
			return 0, io.EOF
		}
		if s.body == nil {
			ctx, cancel := context.WithCancel(s.z.ctx)
			body, err := s.z.open(ctx, s.off, s.left)
			if err != nil {
				cancel()
				return 0, err
			}
			s.body, s.cancel = body, cancel
			s.watchdog = time.AfterFunc(s.z.stall, cancel)
		}
		s.watchdog.Reset(s.z.stall)
		n, err := s.body.Read(p[:min(int64(len(p)), s.left)])
		s.watchdog.Stop() // the time until the next Read is the caller's
		s.off += int64(n)
		s.left -= int64(n)
		s.z.received(n)
		if err != nil && s.left > 0 {
			s.Close()
			if ctxErr := s.z.ctx.Err(); ctxErr != nil {
				return n, ctxErr
			}
			if s.resumes++; s.resumes > maxResumes {
				return n, fmt.Errorf("%w: the download broke off %d times: %w", ErrNetwork, s.resumes, err)
			}
		}
		if n > 0 {
			return n, nil
		}
	}
}

// Close ends the current connection.
func (s *rangeStream) Close() {
	if s.body != nil {
		s.watchdog.Stop()
		s.cancel()
		_ = s.body.Close()
		s.body = nil
	}
}

// read passes the decompressed content of a file to fn, which must read
// all of it, and verifies its size and CRC-32.
func (z *remoteZip) read(name string, limit int64, fn func(io.Reader) error) error {
	f := z.files[name]
	if f == nil {
		return fmt.Errorf("%w: the archive has no file %q", ErrFeed, name)
	}
	size := int64(f.UncompressedSize64)     //nolint:gosec // checked below
	compressed := int64(f.CompressedSize64) //nolint:gosec // checked below
	if size < 0 || size > limit || compressed <= 0 || compressed > z.size {
		return fmt.Errorf("%w: %s: size %d (compressed %d) is out of bounds", ErrFeed, name, f.UncompressedSize64, f.CompressedSize64)
	}
	if f.Method != zip.Deflate || f.Flags&1 != 0 {
		return fmt.Errorf("%w: %s: unsupported compression method %d or encryption", ErrFeed, name, f.Method)
	}
	off, err := f.DataOffset()
	if err != nil {
		return fmt.Errorf("%s: %w", name, badZip(err))
	}
	s := z.stream(off, compressed)
	defer s.Close()
	inflate := flate.NewReader(bufio.NewReaderSize(s, 256<<10))
	defer func() { _ = inflate.Close() }()
	v := &verifier{r: inflate, left: size, want: f.CRC32}
	if err := fn(v); err != nil {
		return fmt.Errorf("%s: %w", name, badZip(err))
	}
	if !v.done {
		// fn stopped at what it took for the end.
		if n, err := v.Read(make([]byte, 1)); n > 0 || !errors.Is(err, io.EOF) {
			return fmt.Errorf("%s: %w", name, badZip(fmt.Errorf("data after the end: %w", err)))
		}
	}
	return nil
}

// verifier passes r on and turns its io.EOF into an error unless exactly
// the declared content was read.
type verifier struct {
	r    io.Reader
	left int64
	sum  uint32
	want uint32
	done bool
}

func (v *verifier) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	v.left -= int64(n)
	v.sum = crc32.Update(v.sum, crc32.IEEETable, p[:n])
	if v.left < 0 {
		return 0, fmt.Errorf("%w: more data than declared", ErrFeed)
	}
	if errors.Is(err, io.EOF) {
		if v.left > 0 {
			return n, fmt.Errorf("%w: %d bytes less than declared", ErrFeed, v.left)
		}
		if v.sum != v.want {
			return n, fmt.Errorf("%w: wrong CRC-32", ErrFeed)
		}
		v.done = true
	}
	return n, err
}
