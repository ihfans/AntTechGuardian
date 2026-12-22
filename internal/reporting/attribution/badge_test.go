// SPDX-License-Identifier: AGPL-3.0-or-later

package attribution_test

import (
	"encoding/xml"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/assets/badge"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
)

// svgDoc is the subset of the badge SVG structure the tests inspect.
type svgDoc struct {
	XMLName xml.Name `xml:"svg"`
	Role    string   `xml:"role,attr"`
	Label   string   `xml:"aria-label,attr"`
	Title   string   `xml:"title"`
	Rects   []struct {
		ID   string `xml:"id,attr"`
		Fill string `xml:"fill,attr"`
	} `xml:"rect"`
	Texts []struct {
		Fill     string `xml:"fill,attr"`
		FontSize string `xml:"font-size,attr"`
		Body     string `xml:",chardata"`
	} `xml:"text"`
}

// relativeLuminance implements the WCAG 2.x definition for an sRGB color
// written as #RRGGBB.
func relativeLuminance(hex string) (float64, error) {
	if len(hex) != 7 || hex[0] != '#' {
		return 0, fmt.Errorf("unsupported color %q", hex)
	}
	var ch [3]float64
	for i := range ch {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			return 0, fmt.Errorf("color %q: %w", hex, err)
		}
		c := float64(v) / 255
		if c <= 0.04045 {
			ch[i] = c / 12.92
		} else {
			ch[i] = math.Pow((c+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*ch[0] + 0.7152*ch[1] + 0.0722*ch[2], nil
}

func contrastRatio(a, b string) (float64, error) {
	la, err := relativeLuminance(a)
	if err != nil {
		return 0, err
	}
	lb, err := relativeLuminance(b)
	if err != nil {
		return 0, err
	}
	return (max(la, lb) + 0.05) / (min(la, lb) + 0.05), nil
}

func TestContrastRatioKnownValues(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want float64
	}{
		{"#000000", "#FFFFFF", 21},
		{"#FFFFFF", "#FFFFFF", 1},
		{"#777777", "#FFFFFF", 4.48},
	} {
		got, err := contrastRatio(c.a, c.b)
		if err != nil {
			t.Fatal(err)
		}
		if math.Abs(got-c.want) > 0.01 {
			t.Errorf("contrast(%s, %s) = %.3f, want %.2f", c.a, c.b, got, c.want)
		}
	}
}

func TestBadges(t *testing.T) {
	files, err := fs.Glob(badge.FS, "*.svg")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || !slices.Contains(files, badge.Light) || !slices.Contains(files, badge.Dark) {
		t.Fatalf("badge files = %v, want light and dark variants", files)
	}
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			raw, err := fs.ReadFile(badge.FS, f)
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			if len(raw) > 2048 {
				t.Errorf("badge is %d bytes, keep it under 2 KiB", len(raw))
			}
			// Self-contained: no links, scripts, external fonts or images.
			for _, bad := range []string{"href", "<script", "@import", "url(", "<image", "<style", "xlink"} {
				if strings.Contains(src, bad) {
					t.Errorf("badge contains %q", bad)
				}
			}
			var doc svgDoc
			if err := xml.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("invalid SVG: %v", err)
			}
			if doc.Role != "img" {
				t.Errorf("role = %q, want img", doc.Role)
			}
			if doc.Title != attribution.Text || doc.Label != attribution.Text {
				t.Errorf("title %q / aria-label %q, want %q", doc.Title, doc.Label, attribution.Text)
			}
			if len(doc.Texts) != 1 || doc.Texts[0].Body != attribution.Text {
				t.Fatalf("visible text = %+v, want exactly %q", doc.Texts, attribution.Text)
			}
			if size, _ := strconv.ParseFloat(doc.Texts[0].FontSize, 64); size < 11 {
				t.Errorf("font-size %q is too small to read", doc.Texts[0].FontSize)
			}
			bg := ""
			for _, r := range doc.Rects {
				if r.ID == "bg" {
					bg = r.Fill
				}
			}
			ratio, err := contrastRatio(doc.Texts[0].Fill, bg)
			if err != nil {
				t.Fatal(err)
			}
			if ratio < 4.5 {
				t.Errorf("contrast %s on %s is %.2f:1, WCAG AA needs 4.5:1", doc.Texts[0].Fill, bg, ratio)
			}
			t.Logf("contrast %s on %s: %.2f:1", doc.Texts[0].Fill, bg, ratio)
		})
	}
}
