package cache

import "time"

type entry struct {
	value   string
	expires time.Time
}

// Cache keeps strings for ttl. It is not safe for concurrent use.
type Cache struct {
	ttl   time.Duration
	now   func() time.Time
	items map[string]entry
}

// New returns an empty cache. now is the clock, so that a test can move time.
func New(ttl time.Duration, now func() time.Time) *Cache {
	return &Cache{ttl: ttl, now: now, items: map[string]entry{}}
}

// Set stores the value and restarts the time it is kept.
func (c *Cache) Set(key, value string) {
	c.items[key] = entry{value: value, expires: c.now().Add(c.ttl)}
}

// Get returns the value, or false when the key is unknown or its time is up.
func (c *Cache) Get(key string) (string, bool) {
	e, ok := c.items[key]
	if !ok || !c.now().Before(e.expires) {
		return "", false
	}
	return e.value, true
}

// Purge removes every entry whose time is up.
func (c *Cache) Purge() {
	for key, e := range c.items {
		if !c.now().Before(e.expires) {
			delete(c.items, key)
		}
	}
}

// Len is the number of entries held, expired ones included until they are purged.
func (c *Cache) Len() int {
	return len(c.items)
}
