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
	"strconv"
	"strings"
	"time"

	"github.com/knadh/koanf/maps"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/v2"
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

var knownKeys = []string{KeyLang, KeyCI, KeyNoColor, KeyLogLevel, KeyDBMode, KeyDBMaxAge, KeyMinimumReleaseAge}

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
	Source string
	Err    error
}

func (e *Error) Error() string { return e.Source + ": " + e.Err.Error() }

func (e *Error) Unwrap() error { return e.Err }

// Load resolves the configuration from src.
func Load(src Source) (Config, error) {
	k := koanf.New(".")

	file, explicit := src.File, src.File != ""
	if !explicit {
		file = lookupEnv(src.Environ, EnvConfig)
		explicit = file != ""
	}
	if !explicit && src.Dir != "" {
		file = filepath.Join(src.Dir, DefaultFile)
	}
	loadedFile := ""
	if file != "" {
		b, err := readFile(file)
		switch {
		case err == nil:
			if err := k.Load(rawBytes(b), yaml.Parser()); err != nil {
				return Config{}, &Error{Source: file, Err: err}
			}
			loadedFile = file
		case !explicit && errors.Is(err, fs.ErrNotExist):
			// No default file: nothing to load.
		default:
			return Config{}, &Error{Source: file, Err: err}
		}
	}

	conventional := map[string]any{}
	if v := lookupEnv(src.Environ, "CI"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			conventional[KeyCI] = b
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
		TransformFunc: func(key, value string) (string, any) {
			key = strings.ToLower(strings.TrimPrefix(key, EnvPrefix))
			if strings.HasPrefix(key, "db_") {
				// ANTGUARD_DB_MAX_AGE is db.max_age.
				key = "db." + strings.TrimPrefix(key, "db_")
			}
			if !isKnownKey(key) {
				return "", nil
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
	if err := k.Unmarshal("", &cfg); err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	cfg.File = loadedFile
	cfg.Lang = strings.TrimSpace(cfg.Lang)
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	switch cfg.LogLevel {
	case LogError, LogWarn, LogInfo, LogDebug:
	default:
		return Config{}, &Error{
			Source: describe(loadedFile),
			Err:    fmt.Errorf("invalid log_level %q (want error, warn, info or debug)", cfg.LogLevel),
		}
	}
	if err := cfg.DB.resolve(); err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	if err := cfg.Scope.resolve(); err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	age, err := parseReleaseAge(k.Get(KeyMinimumReleaseAge))
	if err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	cfg.MinimumReleaseAge = age
	if err := cfg.Registries.resolve(); err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	if err := cfg.PublicMirrors.resolve(k.Raw()); err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	if err := cfg.InternalPackages.resolve(k.Raw()); err != nil {
		return Config{}, &Error{Source: describe(loadedFile), Err: err}
	}
	cfg.Policy = parsePolicy(k.Get(keyPolicy))
	if k.Exists("policies") {
		cfg.Policy.Err = errors.Join(errors.New(`"policies" is not supported by this version; use "policy" with fail_severity and exceptions`), cfg.Policy.Err)
	}
	return cfg, nil
}

// resolve validates the database settings and parses max_age.
func (d *DB) resolve() error {
	d.Mode = strings.ToLower(strings.TrimSpace(d.Mode))
	switch d.Mode {
	case "":
		d.Mode = DBModeOnline
	case DBModeOnline, DBModeAirgapped:
	default:
		return fmt.Errorf("invalid db.mode %q (want %s or %s)", d.Mode, DBModeOnline, DBModeAirgapped)
	}
	d.MaxAgeText = strings.TrimSpace(d.MaxAgeText)
	d.MaxAge = 0
	if d.MaxAgeText != "" {
		age, err := ParseAge(d.MaxAgeText)
		if err != nil {
			return fmt.Errorf("invalid db.max_age: %w", err)
		}
		d.MaxAge = age
	}
	if d.Airgapped() && d.MaxAge == 0 {
		return errors.New("db.mode airgapped requires an explicit db.max_age (for example 7d, matching how often database files are imported)")
	}
	return nil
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
			return 0, fmt.Errorf("%q is not a duration such as 7d or 36h", s)
		}
		total = time.Duration(days) * 24 * time.Hour // #nosec G115 -- days fits in 16 bits
		rest = rest[i+1:]
	}
	if rest != "" {
		d, err := time.ParseDuration(rest)
		if err != nil || d < 0 || strings.ContainsAny(rest, "+-") {
			return 0, fmt.Errorf("%q is not a duration such as 7d or 36h", s)
		}
		total += d
	}
	if total <= 0 {
		return 0, fmt.Errorf("%q must be greater than zero", s)
	}
	if total > maxAgeLimit {
		return 0, fmt.Errorf("%q is longer than 366 days", s)
	}
	return total, nil
}

func describe(file string) string {
	if file == "" {
		return "configuration"
	}
	return file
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
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileSize {
		return nil, fmt.Errorf("file larger than %d bytes", maxFileSize)
	}
	return b, nil
}

// rawBytes is a koanf.Provider serving an in-memory document.
type rawBytes []byte

func (r rawBytes) ReadBytes() ([]byte, error) { return r, nil }

func (r rawBytes) Read() (map[string]any, error) {
	return nil, errors.New("rawBytes provider requires a parser")
}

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
