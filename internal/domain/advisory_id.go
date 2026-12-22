// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// maxAdvisoryIDLength bounds advisory identifiers accepted from untrusted
// input.
const maxAdvisoryIDLength = 128

// AdvisoryID is a normalized advisory identifier such as "CVE-2021-44228",
// "GHSA-jfh8-c2jp-5v3q", "EUVD-2025-1234", "MAL-2025-42" or "GO-2022-0603".
// Obtain one with [ParseAdvisoryID].
type AdvisoryID string

// IDKind classifies an advisory identifier by its issuing namespace.
type IDKind int

// Identifier kinds. [IDKindOther] covers every other OSV-style identifier
// (for example GO-, PYSEC-, RUSTSEC- or OSV- prefixed IDs).
const (
	IDKindOther IDKind = iota
	IDKindCVE
	IDKindGHSA
	IDKindEUVD
	IDKindMAL
)

// String returns the conventional prefix of the kind, or "OTHER".
func (k IDKind) String() string {
	switch k {
	case IDKindCVE:
		return "CVE"
	case IDKindGHSA:
		return "GHSA"
	case IDKindEUVD:
		return "EUVD"
	case IDKindMAL:
		return "MAL"
	default:
		return "OTHER"
	}
}

var (
	cvePattern     = regexp.MustCompile(`^(?i:cve)-[0-9]{4}-[0-9]{4,19}$`)
	ghsaPattern    = regexp.MustCompile(`^(?i:ghsa(-[23456789cfghjmpqrvwx]{4}){3})$`)
	euvdPattern    = regexp.MustCompile(`^(?i:euvd)-[0-9]{4}-[0-9]{1,19}$`)
	malPattern     = regexp.MustCompile(`^(?i:mal)-[0-9]{4}-[0-9]{1,19}$`)
	genericPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9][A-Za-z0-9._:-]*$`)
)

// ParseAdvisoryID validates and normalizes an advisory identifier. CVE, EUVD
// and MAL identifiers are upper-cased; GHSA identifiers get an upper-case
// prefix and a lower-case body, as GitHub publishes them. Other identifiers
// must look like "PREFIX-REST" and are kept as given, because their case is
// defined by the issuing database. Surrounding white space is removed.
func ParseAdvisoryID(s string) (AdvisoryID, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("advisory id is empty")
	}
	if len(s) > maxAdvisoryIDLength {
		return "", fmt.Errorf("advisory id is longer than %d bytes", maxAdvisoryIDLength)
	}
	switch {
	case cvePattern.MatchString(s), euvdPattern.MatchString(s), malPattern.MatchString(s):
		return AdvisoryID(strings.ToUpper(s)), nil
	case ghsaPattern.MatchString(s):
		return AdvisoryID("GHSA" + strings.ToLower(s[4:])), nil
	case genericPattern.MatchString(s):
		upper := strings.ToUpper(s)
		for _, prefix := range []string{"CVE-", "GHSA-", "EUVD-", "MAL-"} {
			if strings.HasPrefix(upper, prefix) {
				return "", fmt.Errorf("advisory id %q has a %s prefix but is malformed", s, strings.TrimSuffix(prefix, "-"))
			}
		}
		return AdvisoryID(s), nil
	}
	return "", fmt.Errorf("advisory id %q is malformed", s)
}

// Kind returns the namespace of the identifier. It assumes id came from
// [ParseAdvisoryID].
func (id AdvisoryID) Kind() IDKind {
	s := string(id)
	switch {
	case strings.HasPrefix(s, "CVE-"):
		return IDKindCVE
	case strings.HasPrefix(s, "GHSA-"):
		return IDKindGHSA
	case strings.HasPrefix(s, "EUVD-"):
		return IDKindEUVD
	case strings.HasPrefix(s, "MAL-"):
		return IDKindMAL
	}
	return IDKindOther
}

// kindRank orders identifier kinds for canonical selection: lower is
// preferred.
func kindRank(k IDKind) int {
	switch k {
	case IDKindCVE:
		return 0
	case IDKindGHSA:
		return 1
	case IDKindEUVD:
		return 2
	case IDKindMAL:
		return 3
	default:
		return 4
	}
}

// CanonicalAdvisoryID picks the identifier that represents a group of
// aliases. A CVE identifier is preferred, then GHSA, EUVD, MAL and finally
// any other identifier; ties are broken by the lexically smallest value.
// The choice depends only on the set of identifiers, not on their order. It
// returns "" for an empty input.
func CanonicalAdvisoryID(ids ...AdvisoryID) AdvisoryID {
	var best AdvisoryID
	for _, id := range ids {
		if id == "" {
			continue
		}
		if best == "" || compareCanonical(id, best) < 0 {
			best = id
		}
	}
	return best
}

func compareCanonical(a, b AdvisoryID) int {
	return cmp.Or(
		cmp.Compare(kindRank(a.Kind()), kindRank(b.Kind())),
		cmp.Compare(a, b),
	)
}

// SortAdvisoryIDs sorts ids in canonical preference order and removes
// duplicates and empty values, returning the result.
func SortAdvisoryIDs(ids []AdvisoryID) []AdvisoryID {
	out := slices.DeleteFunc(slices.Clone(ids), func(id AdvisoryID) bool { return id == "" })
	slices.SortFunc(out, compareCanonical)
	return slices.Compact(out)
}
