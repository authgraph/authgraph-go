package authgraph

import (
	"sync"
	"time"
)

type cacheEntry struct {
	allowed   bool
	expiresAt time.Time
}

// decisionCache is a thread-safe LRU cache with TTL for permission checks.
type decisionCache struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
	maxSize int
	ttl     time.Duration
}

func newDecisionCache(maxSize int, ttl time.Duration) *decisionCache {
	return &decisionCache{
		entries: make(map[string]cacheEntry, maxSize),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

func (c *decisionCache) get(key string) (bool, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()

	if !ok {
		return false, false
	}
	if time.Now().After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
		return false, false
	}
	return entry.allowed, true
}

func (c *decisionCache) set(key string, allowed bool) {
	c.mu.Lock()
	// Evict if at capacity (simple random eviction)
	if len(c.entries) >= c.maxSize {
		for k := range c.entries {
			delete(c.entries, k)
			break
		}
	}
	c.entries[key] = cacheEntry{
		allowed:   allowed,
		expiresAt: time.Now().Add(c.ttl),
	}
	c.mu.Unlock()
}

func (c *decisionCache) clear() {
	c.mu.Lock()
	c.entries = make(map[string]cacheEntry, c.maxSize)
	c.mu.Unlock()
}

func (c *decisionCache) size() int {
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	return n
}

func cacheKey(subjectType, subjectID, permission, resourceType, resourceID string) string {
	return subjectType + ":" + subjectID + ":" + permission + ":" + resourceType + ":" + resourceID
}
