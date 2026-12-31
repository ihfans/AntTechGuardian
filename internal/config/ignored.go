// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// Codes of a [Warning]. They appear in JSON reports.
const (
	// WarnUnknownKey: the configuration file has a key that antguard does
	// not know.
	WarnUnknownKey = "unknown_key"
	// WarnDottedKey: the file writes a known key as one name with a dot
	// ("db.mode: online") instead of a section, which has no effect.
	WarnDottedKey = "dotted_key"
	// WarnUnknownVariable: an ANTGUARD_* environment variable is not known.
	WarnUnknownVariable = "unknown_variable"
	// WarnFileOnly: an ANTGUARD_* environment variable names a key that is
	// read from the configuration file only.
	WarnFileOnly = "file_only_key"
	// WarnNotFromFile: the configuration file has a key that only the
	// environment or a flag can set.
	WarnNotFromFile = "not_from_file"
	// WarnUnusedFile: the scanned directory has a configuration file that
	// is not used. Load does not report it: it does not know what is
	// scanned.
	WarnUnusedFile = "unused_file"
	// WarnFileName: the directory where antguard runs has a file whose name
	// is almost that of the configuration file (.antguard.yml). It is not
	// read.
	WarnFileName = "wrong_file_name"
)

// Warning is a setting that is present but has no effect. It never holds a
// value, which could be a secret.
type Warning struct {
	// Code is one of the Warn constants.
	Code string
	// File is the configuration file, empty for an environment variable.
	File string
	// Name is the key or the environment variable; empty for a file.
	Name string
	// Suggestion is the key or the variable that is probably meant, or
	// empty.
	Suggestion string
}

// maxComparedName bounds the names that are compared with the known ones.
const maxComparedName = 64

// MisnamedFile is the name that is easily mistaken for [DefaultFile].
const MisnamedFile = ".antguard.yml"

// misnamedFile returns a warning when the directory of src has a
// [MisnamedFile] that has no effect. used is the file in use, or empty. When
// the user chose a file, no name is looked up and nothing is mistaken.
func misnamedFile(src Source, used string) []Warning {
	if src.Dir == "" || src.File != "" || lookupEnv(src.Environ, EnvConfig) != "" {
		return nil
	}
	file := filepath.Join(src.Dir, MisnamedFile)
	info, err := os.Lstat(file)
	if err != nil || info.IsDir() {
		return nil
	}
	if used != "" {
		a, errA := os.Stat(file)
		b, errB := os.Stat(used)
		if errA == nil && errB == nil && os.SameFile(a, b) {
			return nil // A link to the file in use.
		}
	}
	return []Warning{{Code: WarnFileName, File: file, Suggestion: DefaultFile}}
}

// internalVariables are the ANTGUARD_* variables of the tests and build
// scripts of antguard itself, which a developer may have exported.
var internalVariables = []string{
	"ANTGUARD_REGRESSION_REPORT",
	"ANTGUARD_TEST_LOCK_DB",
	"ANTGUARD_UPDATE_GOLDEN",
}

// fileKeys returns every key of the configuration file. The keys of a list
// entry follow the key of the list and "[]".
func fileKeys() []string {
	out := []string{
		KeyMinimumReleaseAge, keyPolicy, keyPolicy + ".fail_severity", keyPolicy + ".exceptions",
	}
	var walk func(prefix string, t reflect.Type)
	walk = func(prefix string, t reflect.Type) {
		for _, f := range reflect.VisibleFields(t) {
			tag := f.Tag.Get("koanf")
			if tag == "" || tag == "-" {
				continue
			}
			key := prefix + tag
			out = append(out, key)
			switch {
			case f.Type.Kind() == reflect.Struct:
				walk(key+".", f.Type)
			case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct:
				walk(key+"[].", f.Type.Elem())
			case f.Type.Kind() == reflect.Map:
				for eco := range registryEcosystems {
					out = append(out, key+"."+eco)
				}
			}
		}
	}
	walk("", reflect.TypeFor[Config]())
	slices.Sort(out)
	return out
}

var listIndex = regexp.MustCompile(`\[\d+\]`)

// ignoredKeys turns the keys of file that nothing read into warnings.
func ignoredKeys(file string, unused []string) []Warning {
	known := fileKeys()
	var out []Warning
	for _, key := range unused {
		switch key {
		case KeyMinimumReleaseAge, keyPolicy:
			continue // Read on their own.
		case "policies":
			continue // Reported as an invalid policy.
		}
		if strings.EqualFold(key, KeyRegistryLookup) {
			continue // See registryLookup and fileLookup.
		}
		w := Warning{Code: WarnUnknownKey, File: file, Name: key}
		general := listIndex.ReplaceAllString(key, "[]")
		if slices.Contains(known, general) {
			w.Code = WarnDottedKey
			out = append(out, w)
			continue
		}
		// An entry of a list has only the keys of its own list.
		entry := ""
		if i := strings.LastIndex(general, "[]."); i >= 0 {
			entry = general[:i+3]
		}
		var candidates []string
		for _, k := range known {
			if strings.HasPrefix(k, entry) && !strings.Contains(k[len(entry):], "[]") {
				candidates = append(candidates, k)
			}
		}
		if s := closest(general, candidates); s != "" {
			if entry != "" {
				// Name the same entry as the key does.
				s = key[:strings.LastIndex(key, "].")+2] + s[len(entry):]
			}
			w.Suggestion = s
		}
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b Warning) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// ignoredVariables returns a warning for every ANTGUARD_* variable that has
// no effect.
func ignoredVariables(environ []string) []Warning {
	candidates := append(slices.Clone(knownKeys), "config")
	var fileOnly []string
	for _, k := range fileKeys() {
		if !strings.Contains(k, "[]") && !isKnownKey(k) {
			fileOnly = append(fileOnly, k)
		}
	}
	var out []Warning
	seen := map[string]bool{}
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, EnvPrefix) || seen[name] {
			continue
		}
		seen[name] = true
		key := envKey(name)
		if name == EnvConfig || isKnownKey(key) || slices.Contains(internalVariables, name) {
			continue
		}
		w := Warning{Code: WarnUnknownVariable, Name: name}
		if i := slices.IndexFunc(fileOnly, func(k string) bool { return plainName(k) == plainName(key) }); i >= 0 {
			w.Code, w.Suggestion = WarnFileOnly, fileOnly[i]
		} else if s := closest(key, candidates); s != "" {
			w.Suggestion = envName(s)
		}
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b Warning) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// envKey returns the key that an ANTGUARD_* variable sets:
// ANTGUARD_DB_MAX_AGE is db.max_age.
func envKey(name string) string {
	key := strings.ToLower(strings.TrimPrefix(name, EnvPrefix))
	if rest, ok := strings.CutPrefix(key, "db_"); ok {
		key = "db." + rest
	}
	return key
}

// envName is the reverse of envKey.
func envName(key string) string {
	return EnvPrefix + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

// plainName is a key without the differences that people get wrong most.
func plainName(key string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "", "[]", "").Replace(strings.ToLower(key))
}

// closest returns the candidate that name most likely stands for, or "" when
// none is close.
func closest(name string, candidates []string) string {
	plain := plainName(name)
	if plain == "" || len(name) > maxComparedName {
		return ""
	}
	best, bestDistance := "", 0
	for _, c := range candidates {
		p := plainName(c)
		d := editDistance(plain, p)
		if d <= min(3, max(1, max(len(plain), len(p))/3)) && (best == "" || d < bestDistance) {
			best, bestDistance = c, d
		}
	}
	if best != "" {
		return best
	}
	// The right name in the wrong place ("max_age" for "db.max_age"), or
	// only its start ("minimum_release"). A guess must be the only one.
	last := plainName(name[strings.LastIndexByte(name, '.')+1:])
	for _, c := range candidates {
		if plainName(c[strings.LastIndexByte(c, '.')+1:]) == last || len(plain) >= 5 && strings.HasPrefix(plainName(c), plain) {
			if best != "" {
				return ""
			}
			best = c
		}
	}
	return best
}

// editDistance counts the insertions, deletions, replacements and swaps of
// neighbours that turn a into b.
func editDistance(a, b string) int {
	before, prev := make([]int, len(b)+1), make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], before[j-2]+1)
			}
		}
		before, prev = prev, cur
	}
	return prev[len(b)]
}
