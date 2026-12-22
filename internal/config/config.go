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
)

var knownKeys = []string{KeyLang, KeyCI, KeyNoColor, KeyLogLevel}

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

	// File is the configuration file that was loaded, if any.
	File string `koanf:"-"`
}

// Defaults returns the built-in configuration.
func Defaults() Config {
	return Config{LogLevel: LogWarn}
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
	return cfg, nil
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
	return out, nil
}
