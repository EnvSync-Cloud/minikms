package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// v2 is a hash. v1 was a sorted set at ratelimit:<caller>.
// The names stay separate so a rolling upgrade does not read the wrong type.
// While both versions are serving, a caller can spend each bucket.
const (
	keyPrefix       = "ratelimit:v2:"
	legacyKeyPrefix = "ratelimit:"
)

// RateLimiter is a Redis token bucket shared by every replica.
// Refill is MINIKMS_RATE_LIMIT_PER_SECOND. Capacity is MINIKMS_RATE_LIMIT_BURST.
// A rejected call does not consume a token. Redis errors fail closed.
// There is no in-memory allow path.
type RateLimiter struct {
	client     *redis.Client
	maxPerSec  int
	burstLimit int
	script     *redis.Script
}

const allowScript = `
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])

local clock = redis.call('TIME')
local now_ms = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)

local function num(v)
  if v == false or v == nil then
    return nil
  end
  return tonumber(v)
end

local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = num(data[1])
local ts = num(data[2])
if tokens == nil or ts == nil then
  tokens = capacity
  ts = now_ms
else
  local elapsed = now_ms - ts
  if elapsed < 0 then
    elapsed = 0
  end
  tokens = math.min(capacity, tokens + elapsed * rate / 1000)
end

local allowed = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
end

redis.call('HSET', key, 'tokens', string.format('%.6f', tokens), 'ts', tostring(now_ms))
redis.call('PEXPIRE', key, ttl_ms)
return allowed
`

// NewRateLimiter creates a Redis-backed token bucket.
// maxPerSec is the sustained refill rate. burstLimit is the bucket capacity.
// A cold bucket starts full.
func NewRateLimiter(client *redis.Client, maxPerSec, burstLimit int) *RateLimiter {
	return &RateLimiter{
		client:     client,
		maxPerSec:  maxPerSec,
		burstLimit: burstLimit,
		script:     redis.NewScript(allowScript),
	}
}

// Allow reports whether one call from key may proceed.
func (r *RateLimiter) Allow(ctx context.Context, key string) (bool, error) {
	if r == nil || r.client == nil || r.maxPerSec <= 0 || r.burstLimit <= 0 {
		return false, fmt.Errorf("rate limit is not configured")
	}
	ttl := tokenTTL(r.maxPerSec, r.burstLimit)
	result, err := r.script.Run(ctx, r.client, []string{keyPrefix + key}, r.maxPerSec, r.burstLimit, ttl.Milliseconds()).Int()
	if err != nil {
		return false, fmt.Errorf("rate limit check failed: %w", err)
	}
	return result == 1, nil
}

// Reset clears the bucket for key.
func (r *RateLimiter) Reset(ctx context.Context, key string) error {
	if r == nil || r.client == nil {
		return fmt.Errorf("rate limit is not configured")
	}
	return r.client.Del(ctx, keyPrefix+key, legacyKeyPrefix+key).Err()
}

// tokenTTL keeps an idle bucket until it would have refilled, plus a margin.
// Expiring sooner would grant a fresh full burst while tokens were still due.
func tokenTTL(rate, capacity int) time.Duration {
	refill := time.Duration(float64(capacity)/float64(rate)*float64(time.Second)) + 2*time.Second
	if refill < 2*time.Second {
		return 2 * time.Second
	}
	return refill
}
