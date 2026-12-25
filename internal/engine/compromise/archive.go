// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"encoding/base64"
	"encoding/hex"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version"
)

// What the hash of a package in a lockfile says about the package file that
// the advisory describes.
const (
	// ArchiveSame: the lockfile names the very file that the advisory
	// recorded as malicious.
	ArchiveSame = "same"
	// ArchiveDifferent: the advisory has a hash for this version, and the
	// lockfile another one. This does not show that the file is harmless.
	ArchiveDifferent = "different"
	// ArchiveNotRecorded: the advisory has no hash for this version.
	ArchiveNotRecorded = "not_in_advisory"
	// ArchiveNoHash: the lockfile has no hash for the package.
	ArchiveNoHash = "not_in_lockfile"
	// ArchiveNotComparable: the two use different kinds of hashes.
	ArchiveNotComparable = "not_comparable"
)

// Archive compares the hash of the package in one lockfile with the hashes
// of package files in the advisories.
type Archive struct {
	Lockfile string
	Status   string
	// Algorithm, Digest (lower-case hexadecimal), File and Advisory describe
	// the recorded file for [ArchiveSame] and [ArchiveDifferent].
	Algorithm, Digest string
	File              string
	Advisory          domain.AdvisoryID
}

// archiveHashes are the hashes an advisory records for one package file.
type archiveHashes struct {
	advisory domain.AdvisoryID
	file     string
	// digests are hexadecimal, by algorithm.
	digests map[string]string
}

// archiveAlgorithms are compared in this order. MD5 is not used by any
// lockfile.
var archiveAlgorithms = []string{"sha512", "sha256", "sha1"}

// compareArchives compares what the lockfile records for pkg with archives.
func compareArchives(pkg *domain.Package, lockfile string, archives []archiveHashes) Archive {
	recorded := map[string]bool{} // "algorithm:hex"
	some := false
	add := func(v string) {
		some = some || strings.TrimSpace(v) != ""
		for _, d := range integrityDigests(v) {
			recorded[d] = true
		}
	}
	for _, o := range pkg.Origins {
		if o.Location.Path != lockfile {
			continue
		}
		add(o.Integrity)
		for _, a := range o.Artifacts {
			add(a.Integrity)
		}
	}
	algorithms := map[string]bool{}
	for d := range recorded {
		a, _, _ := strings.Cut(d, ":")
		algorithms[a] = true
	}

	out := Archive{Lockfile: lockfile, Status: ArchiveNotRecorded}
	for _, a := range archives {
		ofVersion := isArchiveOf(pkg, a.file)
		if ofVersion && out.Status == ArchiveNotRecorded {
			out.Status = ArchiveNotComparable
		}
		for _, algorithm := range archiveAlgorithms {
			digest := strings.ToLower(a.digests[algorithm])
			if len(digest) != digestLength[algorithm] {
				continue
			}
			found := Archive{Lockfile: lockfile, Algorithm: algorithm, Digest: digest, File: a.file, Advisory: a.advisory}
			if recorded[algorithm+":"+digest] {
				found.Status = ArchiveSame
				return found
			}
			if ofVersion && algorithms[algorithm] && out.Status != ArchiveDifferent {
				found.Status = ArchiveDifferent
				out = found
			}
		}
	}
	if !some && out.Status != ArchiveNotRecorded {
		out.Status = ArchiveNoHash
	}
	return out
}

// integrityDigests returns the hashes in an integrity value of a lockfile as
// "algorithm:hex": a Subresource Integrity text or "algorithm:hex" values.
// Other values, such as the checksums of Yarn 2 and later, which are those
// of a converted archive, give none.
func integrityDigests(v string) []string {
	var out []string
	for _, h := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\n' }) {
		algorithm, digest, ok := strings.Cut(h, ":")
		if !ok {
			var b64 string
			if algorithm, b64, ok = strings.Cut(h, "-"); !ok {
				continue
			}
			b64, _, _ = strings.Cut(b64, "?")
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				continue
			}
			digest = hex.EncodeToString(raw)
		}
		algorithm, digest = strings.ToLower(algorithm), strings.ToLower(digest)
		if n := digestLength[algorithm]; n == 0 || n != len(digest) {
			continue
		}
		if _, err := hex.DecodeString(digest); err == nil {
			out = append(out, algorithm+":"+digest)
		}
	}
	return out
}

// isArchiveOf reports whether file is named like a package file of the
// version of pkg, such as "name-1.0.0.tgz" or "name-1.0.0-py3-none-any.whl".
func isArchiveOf(pkg *domain.Package, file string) bool {
	name, v := "", ""
	switch pkg.Ecosystem {
	case domain.EcosystemNPM:
		// The scope is not a part of the file name.
		return file == path.Base(pkg.Name)+"-"+pkg.Version+".tgz"
	case domain.EcosystemPyPI:
		if base, ok := strings.CutSuffix(file, ".whl"); ok {
			parts := strings.Split(base, "-")
			if len(parts) < 5 {
				return false
			}
			name, v = parts[0], parts[1]
			break
		}
		for _, ext := range []string{".tar.gz", ".zip", ".tar.bz2", ".tgz"} {
			if base, ok := strings.CutSuffix(file, ext); ok {
				if i := strings.LastIndexByte(base, '-'); i > 0 {
					name, v = base[:i], base[i+1:]
				}
				break
			}
		}
	}
	if name == "" || domain.PackageNameKey(pkg.Ecosystem, name) != domain.PackageNameKey(pkg.Ecosystem, pkg.Name) {
		return false
	}
	c, err := version.ForEcosystem(pkg.Ecosystem)
	if err != nil {
		return false
	}
	n, err := c.Compare(v, pkg.Version)
	return err == nil && n == 0
}
