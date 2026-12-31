// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config resolves antguard settings from layered sources.
//
// Precedence, from lowest to highest (later layers win):
//
//  1. built-in defaults
//  2. the configuration file: --config / ANTGUARD_CONFIG, otherwise
//     .antguard.yaml in the working directory when it exists
//  3. conventional environment variables: CI, NO_COLOR
//  4. ANTGUARD_* environment variables
//  5. command-line flags that were set explicitly
package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/knadh/koanf/maps"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/v2"
	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// DefaultFile is the configuration file looked up in the working directory.
const DefaultFile = ".antguard.yaml"

// EnvPrefix prefixes every antguard environment variable.
const EnvPrefix = "ANTGUARD_"

// EnvConfig names the environment variable holding the config file path.
const EnvConfig = EnvPrefix + "CONFIG"

// maxFileSize bounds the configuration file read into memory.
const maxFileSize = 1 << 20

// Log levels accepted by LogLevel.
const (
	LogError = "error"
	LogWarn  = "warn"
	LogInfo  = "info"
	LogDebug = "debug"
)

// Keys understood by the loader. Flags and environment variables map onto
// these names; for example ANTGUARD_NO_COLOR and --no-color both set
// "no_color".
const (
	KeyLang     = "lang"
	KeyCI       = "ci"
	KeyNoColor  = "no_color"
	KeyLogLevel = "log_level"
	// KeyDBMode selects how the vulnerability database is kept current:
	// "online" (default) or "airgapped". ANTGUARD_DB_MODE and --airgapped
	// set it too.
	KeyDBMode = "db.mode"
	// KeyDBMaxAge replaces the built-in freshness limits of the database
	// with one explicit maximum age, for example "7d" or "36h". Required in
	// air-gapped mode. ANTGUARD_DB_MAX_AGE sets it too.
	KeyDBMaxAge = "db.max_age"
)

// Database modes accepted by DB.Mode.
const (
	DBModeOnline    = "online"
	DBModeAirgapped = "airgapped"
)

var knownKeys = []string{KeyLang, KeyCI, KeyNoColor, KeyLogLevel, KeyDBMode, KeyDBMaxAge, KeyMinimumReleaseAge, KeyRegistryLookup}

// Config holds resolved global settings.
type Config struct {
	// Lang is the explicitly requested interface language, or empty to
	// follow the system locale.
	Lang string `koanf:"lang"`
	// CI enables non-interactive CI behaviour.
	CI bool `koanf:"ci"`
	// NoColor disables ANSI colors.
	NoColor bool `koanf:"no_color"`
	// LogLevel is one of error, warn, info, debug.
	LogLevel string `koanf:"log_level"`
	// DB configures the vulnerability database.
	DB DB `koanf:"db"`
	// Scope configures what a scan covers. It is read from the
	// configuration file only.
	Scope Scope `koanf:"scope"`
	// MinimumReleaseAge is the release cooldown.
	MinimumReleaseAge ReleaseAge `koanf:"-"`
	// RegistryLookup allows a scan to ask public registries about packages.
	// The configuration file cannot set it.
	RegistryLookup bool `koanf:"-"`
	// Registries lists the registries packages may come from. It is read
	// from the configuration file only.
	Registries Registries `koanf:"registries"`
	// PublicMirrors lists registries that serve the packages of the public
	// one. It is read from the configuration file only.
	PublicMirrors PublicMirrors `koanf:"public_mirrors"`
	// InternalPackages declares package names that must not come from a
	// public registry. It is read from the configuration file only.
	InternalPackages InternalPackages `koanf:"internal_packages"`
	// Policy decides which findings fail a scan. It is read from the
	// configuration file only.
	Policy Policy `koanf:"-"`

	// File is the configuration file that was loaded, if any.
	File string `koanf:"-"`
	// Warnings are the settings that are present but have no effect.
	Warnings []Warning `koanf:"-"`
}

// DB holds the database settings.
type DB struct {
	// Mode is DBModeOnline or DBModeAirgapped.
	Mode string `koanf:"mode"`
	// MaxAgeText is max_age as written in the configuration.
	MaxAgeText string `koanf:"max_age"`
	// MaxAge is the parsed max_age; zero when not set.
	MaxAge time.Duration `koanf:"-"`
}

// Airgapped reports whether the database is kept current without network
// access.
func (d DB) Airgapped() bool { return d.Mode == DBModeAirgapped }

// Defaults returns the built-in configuration.
func Defaults() Config {
	return Config{
		LogLevel: LogWarn, DB: DB{Mode: DBModeOnline},
		MinimumReleaseAge: ReleaseAge{Text: DefaultMinimumReleaseAge, Age: 72 * time.Hour},
		Policy:            Policy{FailSeverity: DefaultFailSeverity},
	}
}

// Source describes where configuration is read from.
type Source struct {
	// File is an explicit configuration file. When set, it must exist.
	File string
	// Dir is the directory searched for DefaultFile when no explicit file
	// is given. Empty disables the lookup.
	Dir string
	// Environ is the process environment in "KEY=value" form.
	Environ []string
	// Flags holds values of explicitly set command-line flags, keyed by
	// configuration key.
	Flags map[string]any
}

// Error reports an invalid configuration.
type Error struct {
	// Source is the configuration file, or the environment variable that
	// has the invalid value; empty when there is neither.
	Source string
	Err    error
}

func (e *Error) Error() string {
	if e.Source == "" {
		return e.Err.Error()
	}
	return e.Source + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// readSource finds and parses the configuration file of src. file is empty
// when there is none.
func readSource(src Source) (file string, values map[string]any, err error) {
	file, explicit := src.File, src.File != ""
	if !explicit {
		file = lookupEnv(src.Environ, EnvConfig)
		explicit = file != ""
	}
	if !explicit && src.Dir != "" {
		file = filepath.Join(src.Dir, DefaultFile)
	}
	if file == "" {
		return "", nil, nil
	}
	b, err := readFile(file)
	switch {
	case err == nil:
	case !explicit && errors.Is(err, fs.ErrNotExist):
		return "", nil, nil // No default file: nothing to load.
	default:
		return "", nil, &Error{Source: file, Err: fileError(err)}
	}
	values, err = yaml.Parser().Unmarshal(b)
	if err != nil {
		return "", nil, &Error{Source: file, Err: yamlError(b, err)}
	}
	return file, values, nil
}

// fileError names the usual reasons why a file cannot be read.
func fileError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return i18n.NewError("cfg_not_found")
	case errors.Is(err, fs.ErrPermission):
		return i18n.NewError("cfg_no_permission")
	}
	return err
}

// yamlError describes a document that is not a set of keys. The text of the
// parser would repeat what the document holds instead.
func yamlError(doc []byte, err error) error {
	var n yamlv3.Node
	if yamlv3.Unmarshal(doc, &n) == nil && len(n.Content) == 1 && n.Content[0].Kind != yamlv3.MappingNode {
		return i18n.NewError("cfg_not_a_mapping")
	}
	return i18n.NewError("cfg_yaml", map[string]any{"Error": strings.TrimPrefix(err.Error(), "yaml: ")})
}

// Language returns the interface language that src asks for, or "" to follow
// the system locale. Unlike [Load] it ignores everything that is invalid, so
// that the errors of Load can be shown in that language.
func Language(src Source) string {
	if v, ok := src.Flags[KeyLang].(string); ok {
		return strings.TrimSpace(v)
	}
	lang, set := "", false
	for _, kv := range src.Environ {
		if name, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, EnvPrefix) && envKey(name) == KeyLang {
			lang, set = v, true
		}
	}
	if !set {
		_, values, _ := readSource(src)
		for key, v := range values {
			if s, ok := v.(string); ok && (key == KeyLang || lang == "" && strings.EqualFold(key, KeyLang)) {
				lang = s
			}
		}
	}
	return strings.TrimSpace(lang)
}

// Load resolves the configuration from src.
func Load(src Source) (Config, error) {
	k := koanf.New(".")
	loadedFile, values, err := readSource(src)
	if err != nil {
		return Config{}, err
	}
	if err := k.Load(fileProvider(values), nil); err != nil {
		return Config{}, &Error{Source: loadedFile, Err: err}
	}

	conventional := map[string]any{}
	// Only a value that says yes counts: any other must not turn off a CI
	// mode that the file turns on, except for the documented false and 0.
	if v := strings.TrimSpace(lookupEnv(src.Environ, "CI")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			conventional[KeyCI] = b
		} else if slices.Contains([]string{"yes", "y", "on"}, strings.ToLower(v)) {
			conventional[KeyCI] = true
		}
	}
	// https://no-color.org: any non-empty value disables color.
	if lookupEnv(src.Environ, "NO_COLOR") != "" {
		conventional[KeyNoColor] = true
	}
	if err := k.Load(mapProvider(conventional), nil); err != nil {
		return Config{}, &Error{Source: "environment", Err: err}
	}

	envProvider := env.Provider(".", env.Opt{
		Prefix:      EnvPrefix,
		EnvironFunc: func() []string { return src.Environ },
		TransformFunc: func(name, value string) (string, any) {
			key := envKey(name)
			if !isKnownKey(key) {
				return "", nil // See ignoredVariables.
			}
			return key, value
		},
	})
	if err := k.Load(envProvider, nil); err != nil {
		return Config{}, &Error{Source: "environment", Err: err}
	}

	if err := k.Load(mapProvider(src.Flags), nil); err != nil {
		return Config{}, &Error{Source: "flags", Err: err}
	}

	cfg := Defaults()
	var decoded mapstructure.Metadata
	if err := k.UnmarshalWithConf("", &cfg, koanf.UnmarshalConf{DecoderConfig: &mapstructure.DecoderConfig{
		Metadata: &decoded, WeaklyTypedInput: true,
	}}); err != nil {
		return Config{}, typeErrors(src, loadedFile, err)
	}
	cfg.Warnings = slices.Concat(misnamedFile(src, loadedFile), fileLookup(loadedFile, values), ignoredKeys(loadedFile, decoded.Unused), ignoredVariables(src.Environ))
	cfg.File = loadedFile
	cfg.Lang = strings.TrimSpace(cfg.Lang)
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	switch cfg.LogLevel {
	case LogError, LogWarn, LogInfo, LogDebug:
	default:
		return Config{}, valueError(src, loadedFile, KeyLogLevel,
			i18n.NewError("cfg_log_level", map[string]any{"Value": fmt.Sprintf("%q", cfg.LogLevel)}))
	}
	if key, err := cfg.DB.resolve(); err != nil {
		return Config{}, valueError(src, loadedFile, key, err)
	}
	if err := cfg.Scope.resolve(); err != nil {
		return Config{}, &Error{Source: loadedFile, Err: err}
	}
	age, err := parseReleaseAge(k.Get(KeyMinimumReleaseAge))
	if err != nil {
		return Config{}, valueError(src, loadedFile, KeyMinimumReleaseAge, err)
	}
	cfg.MinimumReleaseAge = age
	if cfg.RegistryLookup, err = registryLookup(src); err != nil {
		return Config{}, &Error{Err: err}
	}
	if err := cfg.Registries.resolve(); err != nil {
		return Config{}, &Error{Source: loadedFile, Err: err}
	}
	if err := cfg.PublicMirrors.resolve(k.Raw()); err != nil {
		return Config{}, &Error{Source: loadedFile, Err: err}
	}
	if err := cfg.InternalPackages.resolve(k.Raw()); err != nil {
		return Config{}, &Error{Source: loadedFile, Err: err}
	}
	cfg.Policy = parsePolicy(k.Get(keyPolicy))
	if k.Exists("policies") {
		cfg.Policy.Err = errors.Join(i18n.NewError("cfg_policies"), cfg.Policy.Err)
	}
	return cfg, nil
}

// resolve validates the database settings and parses max_age. With an
// error it returns the key that causes it.
func (d *DB) resolve() (key string, err error) {
	d.Mode = strings.ToLower(strings.TrimSpace(d.Mode))
	switch d.Mode {
	case "":
		d.Mode = DBModeOnline
	case DBModeOnline, DBModeAirgapped:
	default:
		return KeyDBMode, i18n.NewError("cfg_db_mode", map[string]any{"Value": fmt.Sprintf("%q", d.Mode)})
	}
	d.MaxAgeText = strings.TrimSpace(d.MaxAgeText)
	d.MaxAge = 0
	if d.MaxAgeText != "" {
		age, err := ParseAge(d.MaxAgeText)
		if err != nil {
			return KeyDBMaxAge, i18n.NewError("cfg_invalid_key", map[string]any{"Key": KeyDBMaxAge, "Error": err})
		}
		d.MaxAge = age
	}
	if d.Airgapped() && d.MaxAge == 0 {
		return KeyDBMode, i18n.NewError("cfg_airgapped_max_age")
	}
	return "", nil
}

// maxAgeLimit bounds db.max_age; a larger value would disable the
// freshness check in all but name.
const maxAgeLimit = 366 * 24 * time.Hour

// ParseAge parses a positive age such as "7d", "36h" or "1d12h". Days ("d")
// are 24 hours; every unit [time.ParseDuration] accepts is allowed too.
func ParseAge(s string) (time.Duration, error) {
	var total time.Duration
	rest := s
	if i := strings.IndexByte(rest, 'd'); i >= 0 {
		days, err := strconv.ParseUint(rest[:i], 10, 16)
		if err != nil {
			return 0, i18n.NewError("cfg_age_format", map[string]any{"Value": fmt.Sprintf("%q", s), "Example": "7d"})
		}
		total = time.Duration(days) * 24 * time.Hour // #nosec G115 -- days fits in 16 bits
		rest = rest[i+1:]
	}
	if rest != "" {
		d, err := time.ParseDuration(rest)
		if err != nil || d < 0 || strings.ContainsAny(rest, "+-") {
			return 0, i18n.NewError("cfg_age_format", map[string]any{"Value": fmt.Sprintf("%q", s), "Example": "7d"})
		}
		total += d
	}
	if total <= 0 {
		return 0, i18n.NewError("cfg_age_zero", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	if total > maxAgeLimit {
		return 0, i18n.NewError("cfg_age_long", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	return total, nil
}

// typeErrors replaces the errors about values of the wrong type, which name
// Go types, with ones that say what the key accepts.
func typeErrors(src Source, file string, err error) error {
	var inFile, out []error
	var walk func(err error)
	walk = func(err error) {
		if list, ok := any(err).(interface{ Unwrap() []error }); ok {
			for _, e := range list.Unwrap() {
				walk(e)
			}
			return
		}
		d, ok := any(err).(*mapstructure.DecodeError)
		if !ok {
			if inner := errors.Unwrap(err); inner != nil {
				walk(inner)
				return
			}
			inFile = append(inFile, err)
			return
		}
		kind := reflect.Struct
		var parse *mapstructure.ParseError
		var convert *mapstructure.UnconvertibleTypeError
		switch {
		case errors.As(d, &parse):
			kind = parse.Expected.Kind()
		case errors.As(d, &convert):
			kind = convert.Expected.Kind()
		}
		id := "cfg_type_section"
		switch kind {
		case reflect.Bool:
			id = "cfg_type_bool"
		case reflect.String:
			id = "cfg_type_text"
		case reflect.Slice:
			id = "cfg_type_list"
		}
		typed := i18n.NewError(id, map[string]any{"Key": d.Name()})
		if Variable(src, d.Name()) != "" {
			out = append(out, valueError(src, file, d.Name(), typed))
			return
		}
		inFile = append(inFile, typed)
	}
	walk(err)
	if len(inFile) > 0 {
		out = append([]error{&Error{Source: file, Err: errors.Join(inFile...)}}, out...)
	}
	return errors.Join(out...)
}

// Variable returns the environment variable that decides the value of key, or
// "" when a flag, the file or the default does.
func Variable(src Source, key string) string {
	if _, ok := src.Flags[key]; ok || !isKnownKey(key) {
		return ""
	}
	name := ""
	for _, kv := range src.Environ {
		if n, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(n, EnvPrefix) && envKey(n) == key {
			name = n // The last one wins.
		}
	}
	return name
}

// valueError reports the invalid value of key and names where it comes from:
// the variable, or file. The value of a variable is not repeated, because a
// secret can end up in the wrong one.
func valueError(src Source, file, key string, err error) error {
	if _, ok := src.Flags[key]; ok {
		return &Error{Err: err}
	}
	if name := Variable(src, key); name != "" {
		return &Error{Source: name, Err: i18n.Replace(err, "Value", i18n.NewError("cfg_value_hidden"))}
	}
	return &Error{Source: file, Err: err}
}

func isKnownKey(key string) bool {
	for _, k := range knownKeys {
		if k == key {
			return true
		}
	}
	return false
}

// lookupEnv returns the value of key in environ; the last entry wins, like
// os.Getenv on duplicated variables.
func lookupEnv(environ []string, key string) string {
	val := ""
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			val = v
		}
	}
	return val
}

// readFile reads a regular configuration file of bounded size.
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the user chooses their own configuration file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, i18n.NewError("cfg_not_regular")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileSize {
		return nil, i18n.NewError("cfg_too_large", map[string]any{"Max": maxFileSize})
	}
	return b, nil
}

// fileProvider is a koanf.Provider serving a parsed configuration file.
type fileProvider map[string]any

func (f fileProvider) ReadBytes() ([]byte, error) {
	return nil, errors.New("file provider does not support ReadBytes")
}

func (f fileProvider) Read() (map[string]any, error) { return f, nil }

// mapProvider is a koanf.Provider serving a flat key/value map.
type mapProvider map[string]any

func (m mapProvider) ReadBytes() ([]byte, error) {
	return nil, errors.New("map provider does not support ReadBytes")
}

func (m mapProvider) Read() (map[string]any, error) {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	// Keys such as "db.mode" become nested maps, like the file layer.
	return maps.Unflatten(out, "."), nil
}
