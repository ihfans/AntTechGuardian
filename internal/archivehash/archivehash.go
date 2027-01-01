// SPDX-License-Identifier: AGPL-3.0-or-later

// Package archivehash reads the hashes of published package files: those that
// lockfiles record for what they install, and those that advisories record for
// malicious packages. Both are brought into one form, so that equal hashes are
// equal whether they were written in hexadecimal or as Subresource Integrity.
package archivehash

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Algorithms are the supported hash algorithms, the strongest first.
var Algorithms = []string{"sha512", "sha256", "sha1", "md5"}

// lengths has the length of a hexadecimal digest per algorithm.
var lengths = map[string]int{"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}

// Digest is the hash of a file. Digests of different algorithms are never
// equal.
type Digest struct {
	// Algorithm is one of [Algorithms].
	Algorithm string
	// Hex is the hash in lower-case hexadecimal.
	Hex string
}

// New returns the digest with the given hexadecimal value. ok is false when
// the algorithm is not supported or the value is not one of its hashes.
func New(algorithm, value string) (_ Digest, ok bool) {
	d := Digest{strings.ToLower(algorithm), strings.ToLower(strings.TrimSpace(value))}
	if n := lengths[d.Algorithm]; n == 0 || n != len(d.Hex) {
		return Digest{}, false
	}
	if _, err := hex.DecodeString(d.Hex); err != nil {
		return Digest{}, false
	}
	return d, true
}

// empty has the hashes of a file without content. They identify nothing.
var empty = map[string]bool{
	"d41d8cd98f00b204e9800998ecf8427e":                                 true,
	"da39a3ee5e6b4b0d3255bfef95601890afd80709":                         true,
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": true,
	"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
		"47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e": true,
}

// IsEmptyFile reports whether value, in lower-case hexadecimal, is the hash of
// a file without content.
func IsEmptyFile(value string) bool { return empty[value] }

// Parse returns the hashes in an integrity value of a lockfile: a Subresource
// Integrity text or "algorithm:hex" values. Other values, such as the
// checksums of Yarn 2 and later, which are those of a converted archive, give
// none.
func Parse(integrity string) []Digest {
	var out []Digest
	for _, h := range strings.FieldsFunc(integrity, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\r' || r == '\n' }) {
		algorithm, value, ok := strings.Cut(h, ":")
		if !ok {
			var b64 string
			if algorithm, b64, ok = strings.Cut(h, "-"); !ok {
				continue
			}
			b64, _, _ = strings.Cut(b64, "?")
			raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
			if err != nil {
				continue
			}
			value = hex.EncodeToString(raw)
		}
		if d, ok := New(algorithm, value); ok {
			out = append(out, d)
		}
	}
	return out
}

var plainSHA1 = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// fragment returns the hash in the fragment of the URL of a package file:
// "#sha256=<hex>" in Python files, "#<SHA-1>" in files of Yarn 1. The fragment
// of a git URL is a commit and not a hash of a file.
func fragment(url string) []Digest {
	_, f, ok := strings.Cut(url, "#")
	if !ok || strings.HasPrefix(url, "git") || strings.HasPrefix(url, "ssh:") {
		return nil
	}
	if plainSHA1.MatchString(f) {
		f = "sha1=" + f
	}
	var out []Digest
	for _, p := range strings.Split(f, "&") {
		algorithm, value, _ := strings.Cut(p, "=")
		if d, ok := New(algorithm, value); ok {
			out = append(out, d)
		}
	}
	return out
}

func unique(list []Digest) []Digest {
	var out []Digest
	for _, d := range list {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// OfOrigin returns the hashes that a file records for a package.
func OfOrigin(o *domain.Origin) []Digest {
	out := Parse(o.Integrity)
	if !o.VCS {
		out = append(out, fragment(o.Resolved)...)
	}
	if len(o.Artifacts) == 0 {
		return unique(out)
	}
	// Formats that list every file of a release can have hundreds.
	seen := map[Digest]bool{}
	for _, a := range o.Artifacts {
		out = append(append(out, Parse(a.Integrity)...), fragment(a.URL)...)
	}
	return slices.DeleteFunc(out, func(d Digest) bool {
		old := seen[d]
		seen[d] = true
		return old
	})
}

// File is a package file that an advisory records.
type File struct {
	// Ecosystem and Package name the package that the file was published as.
	Ecosystem domain.Ecosystem
	Package   string
	// Name is the file name, which can be empty.
	Name string
}

// Record is the hash of a package file in an advisory.
type Record struct {
	File
	Digest   Digest
	Advisory *domain.Advisory
}

// FromHashes returns the usable hashes of a file that an advisory describes
// with a map of algorithms to values. Keys with the suffix "_sri" hold a
// Subresource Integrity text, which names its algorithm itself: some records
// have a SHA-256 under "sha512_sri".
func FromHashes(hashes map[string]string) []Digest {
	var out []Digest
	for key, value := range hashes {
		if strings.HasSuffix(key, "_sri") {
			out = append(out, Parse(value)...)
		} else if d, ok := New(key, value); ok {
			out = append(out, d)
		}
	}
	out = slices.DeleteFunc(unique(out), func(d Digest) bool { return IsEmptyFile(d.Hex) })
	slices.SortFunc(out, func(a, b Digest) int {
		if a.Algorithm != b.Algorithm {
			return slices.Index(Algorithms, a.Algorithm) - slices.Index(Algorithms, b.Algorithm)
		}
		return strings.Compare(a.Hex, b.Hex)
	})
	return out
}

// Recorded returns the package files with their hashes that an OSV record
// describes, in affected[].database_specific.indicators.package_integrity[].
// complete is false when it has such a field and a part of it cannot be read.
func Recorded(raw []byte) (files map[File][]Digest, complete bool) {
	// Most records have none, and reading a record takes much longer.
	if !bytes.Contains(raw, []byte(`"package_integrity"`)) {
		return nil, true
	}
	var rec struct {
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Specific struct {
				Indicators json.RawMessage `json:"indicators"`
			} `json:"database_specific"`
		} `json:"affected"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return nil, false
	}
	files, complete = map[File][]Digest{}, true
	for _, af := range rec.Affected {
		var ind struct {
			Integrity []json.RawMessage `json:"package_integrity"`
		}
		if len(af.Specific.Indicators) > 0 && json.Unmarshal(af.Specific.Indicators, &ind) != nil {
			complete = false
			continue
		}
		for _, entry := range ind.Integrity {
			var p struct {
				Filename string            `json:"filename"`
				Hashes   map[string]string `json:"hashes"`
			}
			if json.Unmarshal(entry, &p) != nil {
				complete = false
				continue
			}
			ds := FromHashes(p.Hashes)
			if len(ds) == 0 || af.Package.Name == "" {
				complete = false
				continue
			}
			f := File{domain.Ecosystem(af.Package.Ecosystem), af.Package.Name, p.Filename}
			files[f] = unique(append(files[f], ds...))
		}
	}
	return files, complete
}
