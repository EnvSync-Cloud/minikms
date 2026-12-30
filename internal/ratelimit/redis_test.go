package ratelimit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

type clockedLimiter struct {
	limiter *RateLimiter
	server  *miniredis.Miniredis
	now     time.Time
}

func (c *clockedLimiter) advance(d time.Duration) {
	c.now = c.now.Add(d)
	c.server.SetTime(c.now)
}

func testLimiter(t *testing.T, rate, burst int) *clockedLimiter {
	t.Helper()
	server := miniredis.RunT(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	server.SetTime(now)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return &clockedLimiter{
		limiter: NewRateLimiter(client, rate, burst),
		server:  server,
		now:     now,
	}
}

func TestAllow_BurstThenRefill(t *testing.T) {
	clock := testLimiter(t, 10, 10)
	ctx := context.Background()

	allowed := 0
	for i := 0; i < 10; i++ {
		ok, err := clock.limiter.Allow(ctx, "caller")
		if err != nil {
			t.Fatalf("allow %d: %v", i, err)
		}
		if ok {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("burst allowed %d, want 10", allowed)
	}
	ok, err := clock.limiter.Allow(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("call past capacity was allowed")
	}

	clock.advance(100 * time.Millisecond)
	ok, err = clock.limiter.Allow(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("refill did not allow the next call")
	}
}

func TestAllowN_ChargesBatchAtomically(t *testing.T) {
	clock := testLimiter(t, 10, 5)
	ctx := context.Background()

	ok, err := clock.limiter.AllowN(ctx, "caller", 3)
	if err != nil || !ok {
		t.Fatalf("first batch = %v, %v", ok, err)
	}
	ok, err = clock.limiter.AllowN(ctx, "caller", 3)
	if err != nil || ok {
		t.Fatalf("second batch = %v, %v", ok, err)
	}
	ok, err = clock.limiter.AllowN(ctx, "caller", 2)
	if err != nil || !ok {
		t.Fatalf("remaining batch = %v, %v", ok, err)
	}
	ok, err = clock.limiter.Allow(ctx, "caller")
	if err != nil || ok {
		t.Fatalf("follow-up allow = %v, %v", ok, err)
	}
}

func TestAllowN_CostAboveBurstDoesNotConsume(t *testing.T) {
	clock := testLimiter(t, 10, 5)
	ctx := context.Background()
	ok, err := clock.limiter.AllowN(ctx, "caller", 6)
	if err != nil || ok {
		t.Fatalf("over-burst = %v, %v", ok, err)
	}
	ok, err = clock.limiter.AllowN(ctx, "caller", 5)
	if err != nil || !ok {
		t.Fatalf("full burst after reject = %v, %v", ok, err)
	}
}

func TestAllow_RejectDoesNotConsume(t *testing.T) {
	clock := testLimiter(t, 10, 1)
	ctx := context.Background()

	ok, err := clock.limiter.Allow(ctx, "caller")
	if err != nil || !ok {
		t.Fatalf("first allow = %v, %v", ok, err)
	}
	ok, err = clock.limiter.Allow(ctx, "caller")
	if err != nil || ok {
		t.Fatalf("second allow = %v, %v", ok, err)
	}

	clock.advance(50 * time.Millisecond)
	ok, err = clock.limiter.Allow(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("half a token was treated as a full token")
	}

	clock.advance(50 * time.Millisecond)
	ok, err = clock.limiter.Allow(ctx, "caller")
	if err != nil || !ok {
		t.Fatalf("refilled allow = %v, %v", ok, err)
	}
}

func TestAllow_ParallelCallersShareOneToken(t *testing.T) {
	limiter := testLimiter(t, 1, 1).limiter
	ctx := context.Background()
	const n = 32
	var wg sync.WaitGroup
	oks := make([]bool, n)
	errs := make([]error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			oks[i], errs[i] = limiter.Allow(ctx, "same")
		}(i)
	}
	close(start)
	wg.Wait()

	allowed := 0
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if oks[i] {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("allowed %d callers, want 1", allowed)
	}
}

func TestAllow_BucketsAreIndependent(t *testing.T) {
	limiter := testLimiter(t, 1, 1).limiter
	ctx := context.Background()
	if ok, err := limiter.Allow(ctx, "a"); err != nil || !ok {
		t.Fatalf("a = %v, %v", ok, err)
	}
	if ok, err := limiter.Allow(ctx, "b"); err != nil || !ok {
		t.Fatalf("b = %v, %v", ok, err)
	}
}

func TestReset(t *testing.T) {
	limiter := testLimiter(t, 1, 1).limiter
	ctx := context.Background()
	if ok, err := limiter.Allow(ctx, "caller"); err != nil || !ok {
		t.Fatalf("first = %v, %v", ok, err)
	}
	if ok, err := limiter.Allow(ctx, "caller"); err != nil || ok {
		t.Fatalf("second = %v, %v", ok, err)
	}
	if err := limiter.Reset(ctx, "caller"); err != nil {
		t.Fatal(err)
	}
	if ok, err := limiter.Allow(ctx, "caller"); err != nil || !ok {
		t.Fatalf("after reset = %v, %v", ok, err)
	}
}

func TestAllow_IgnoresLegacySortedSet(t *testing.T) {
	clock := testLimiter(t, 1, 1)
	ctx := context.Background()
	client := redis.NewClient(&redis.Options{Addr: clock.server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.ZAdd(ctx, legacyKeyPrefix+"caller", redis.Z{Score: 1, Member: "old"}).Err(); err != nil {
		t.Fatal(err)
	}

	ok, err := clock.limiter.Allow(ctx, "caller")
	if err != nil || !ok {
		t.Fatalf("allow beside a legacy bucket = %v, %v", ok, err)
	}
	if typ, err := client.Type(ctx, legacyKeyPrefix+"caller").Result(); err != nil || typ != "zset" {
		t.Fatalf("legacy key type = %s, %v", typ, err)
	}
	if typ, err := client.Type(ctx, keyPrefix+"caller").Result(); err != nil || typ != "hash" {
		t.Fatalf("v2 key type = %s, %v", typ, err)
	}

	if err := clock.limiter.Reset(ctx, "caller"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{legacyKeyPrefix + "caller", keyPrefix + "caller"} {
		n, err := client.Exists(ctx, key).Result()
		if err != nil || n != 0 {
			t.Fatalf("reset left %s (%d, %v)", key, n, err)
		}
	}
}

func TestAllow_Unconfigured(t *testing.T) {
	ctx := context.Background()
	if _, err := NewRateLimiter(nil, 10, 10).Allow(ctx, "caller"); err == nil {
		t.Fatal("nil client was allowed")
	}
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	if _, err := NewRateLimiter(client, 0, 10).Allow(ctx, "caller"); err == nil {
		t.Fatal("zero rate was allowed")
	}
}
