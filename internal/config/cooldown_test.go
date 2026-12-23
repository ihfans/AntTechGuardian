// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"testing"
	"time"
)

func TestMinimumReleaseAge(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		name, yaml string
		env        []string
		want       time.Duration
		bad        bool
	}{
		{name: "not set", yaml: "lang: en\n", want: 3 * day},
		{name: "null keeps the default", yaml: "minimum_release_age:\n", want: 3 * day},
		{name: "empty keeps the default", yaml: "minimum_release_age: \"\"\n", want: 3 * day},
		{name: "days", yaml: "minimum_release_age: 7d\n", want: 7 * day},
		{name: "hours", yaml: "minimum_release_age: 36h\n", want: 36 * time.Hour},
		{name: "longest", yaml: "minimum_release_age: 90d\n", want: 90 * day},
		{name: "zero", yaml: "minimum_release_age: 0\n", want: 0},
		{name: "zero days", yaml: "minimum_release_age: 0d\n", want: 0},
		{name: "environment wins", yaml: "minimum_release_age: 0\n", env: []string{"ANTGUARD_MINIMUM_RELEASE_AGE=5d"}, want: 5 * day},
		{name: "environment zero", env: []string{"ANTGUARD_MINIMUM_RELEASE_AGE=0"}, want: 0},
		{name: "no unit", yaml: "minimum_release_age: 3\n", bad: true},
		{name: "no unit in a string", yaml: "minimum_release_age: \"3\"\n", bad: true},
		{name: "too long", yaml: "minimum_release_age: 91d\n", bad: true},
		{name: "negative", yaml: "minimum_release_age: -1d\n", bad: true},
		{name: "false is not zero", yaml: "minimum_release_age: false\n", bad: true},
		{name: "word", yaml: "minimum_release_age: off\n", bad: true},
		{name: "list", yaml: "minimum_release_age: [3d]\n", bad: true},
		{name: "map", yaml: "minimum_release_age: {days: 3}\n", bad: true},
		{name: "fraction of a second", yaml: "minimum_release_age: 1500ms\n", bad: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, DefaultFile, c.yaml)
			cfg, err := Load(Source{Dir: dir, Environ: c.env})
			if c.bad {
				if err == nil {
					t.Fatalf("accepted as %+v", cfg.MinimumReleaseAge)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.MinimumReleaseAge.Age != c.want {
				t.Errorf("age = %v, want %v", cfg.MinimumReleaseAge.Age, c.want)
			}
		})
	}
}
