// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestOnce(t *testing.T) {
	runs := 0
	f := func() (int, error) { runs++; return runs, nil }
	for want := 1; want <= 2; want++ {
		if got, err := Once(context.Background(), "k", f); got != want || err != nil {
			t.Errorf("outside of a scan: %d, %v", got, err)
		}
	}

	ctx := withMemo(context.Background())
	runs = 0
	fail := errors.New("time limit")
	if _, err := Once(ctx, "k", func() (int, error) { return 0, fail }); !errors.Is(err, fail) {
		t.Errorf("error = %v", err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got, err := Once(ctx, "k", f); got != 1 || err != nil {
				t.Errorf("in a scan: %d, %v", got, err)
			}
		})
	}
	wg.Wait()
	if got, _ := Once(ctx, "other", f); got != 2 {
		t.Errorf("other key: %d", got)
	}
	if got, _ := Once(ctx, "k", func() (string, error) { return "x", nil }); got != "x" {
		t.Errorf("other type: %q", got)
	}
	if got, _ := Once(withMemo(ctx), "k", f); got != 3 {
		t.Errorf("another scan: %d", got)
	}
}
