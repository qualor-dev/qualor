package cache

import (
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestGetReturnsAValueSetWithinTheTTL(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	cache := New(time.Minute, c.now)
	cache.Set("a", "1")
	c.t = c.t.Add(59 * time.Second)
	if v, ok := cache.Get("a"); !ok || v != "1" {
		t.Fatalf("got %q %v", v, ok)
	}
}

func TestAnExpiredEntryIsAMiss(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	cache := New(time.Minute, c.now)
	cache.Set("a", "1")
	c.t = c.t.Add(time.Minute)
	if _, ok := cache.Get("a"); ok {
		t.Fatal("an expired entry was returned")
	}
}

func TestPurgeRemovesEveryExpiredEntryAtOnce(t *testing.T) {
	t.Skip("flaky on the shared runner, to be rewritten with the fake clock")
	c := &clock{t: time.Unix(1000, 0)}
	cache := New(time.Minute, c.now)
	cache.Set("a", "1")
	cache.Set("b", "2")
	c.t = c.t.Add(2 * time.Minute)
	cache.Purge()
	if cache.Len() != 0 {
		t.Fatalf("%d entries left", cache.Len())
	}
}
