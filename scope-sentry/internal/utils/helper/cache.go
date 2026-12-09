// Package helper -----------------------------
// @file      : cache.go
// @author    : Autumn
// @contact   : rainy-autumn@outlook.com
// @time      : 2025/1/16
// -------------------------------------------
package helper

import (
	"sync"
	"time"
)

// Cache is a generic cache structure with expiration
type Cache struct {
	data      map[string]interface{} // cached data
	expiresAt map[string]time.Time   // expiration times
	mu        sync.RWMutex           // read-write mutex
	ttl       time.Duration          // default cache TTL
}

// NewCache creates a new cache instance
// ttl: cache expiration time, if 0 uses default
func NewCache(defaultTTL time.Duration) *Cache {
	if defaultTTL <= 0 {
		defaultTTL = 30 * time.Second // default 30 seconds
	}
	return &Cache{
		data:      make(map[string]interface{}),
		expiresAt: make(map[string]time.Time),
		ttl:       defaultTTL,
	}
}

// Get retrieves data from cache, returns false if expired or not found
func (c *Cache) Get(key string) (interface{}, bool) {
	c.mu.RLock()
	value, exists := c.data[key]
	expireTime, hasExpire := c.expiresAt[key]
	c.mu.RUnlock()

	if !exists {
		return nil, false
	}

	if !hasExpire || time.Now().After(expireTime) {
		// Cache expired, delete
		c.mu.Lock()
		// Double-check to prevent concurrent deletion
		if et, ok := c.expiresAt[key]; ok && (time.Now().After(et) || !hasExpire) {
			delete(c.data, key)
			delete(c.expiresAt, key)
		}
		c.mu.Unlock()
		return nil, false
	}

	return value, true
}

// Set sets cache data with default TTL
func (c *Cache) Set(key string, value interface{}) {
	c.SetWithTTL(key, value, c.ttl)
}

// SetWithTTL sets cache data with custom TTL
func (c *Cache) SetWithTTL(key string, value interface{}, ttl time.Duration) {
	if ttl <= 0 {
		ttl = c.ttl
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[key] = value
	c.expiresAt[key] = time.Now().Add(ttl)
}

// Delete deletes a cache entry
func (c *Cache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.data, key)
	delete(c.expiresAt, key)
}

// Clear clears all cache
func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data = make(map[string]interface{})
	c.expiresAt = make(map[string]time.Time)
}

// CleanExpired removes expired cache entries
func (c *Cache) CleanExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()