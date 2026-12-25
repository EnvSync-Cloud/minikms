package store

import "sort"

// KeepNewestJTIs selects at most keep live token IDs, preferring keepJTI when
// that ID is still live. liveNewestFirst must contain only currently live
// tokens, newest first. A revoked or missing keepJTI does not occupy a slot,
// so stale cleanup cannot displace newer live tokens in order to retain it.
func KeepNewestJTIs(liveNewestFirst []string, keepJTI string, keep int) map[string]struct{} {
	if keep < 1 {
		keep = 1
	}
	keepers := make(map[string]struct{}, keep)
	if keepJTI != "" {
		for _, jti := range liveNewestFirst {
			if jti == keepJTI {
				keepers[keepJTI] = struct{}{}
				break
			}
		}
	}
	for _, jti := range liveNewestFirst {
		if len(keepers) >= keep {
			break
		}
		if jti == keepJTI {
			continue
		}
		keepers[jti] = struct{}{}
	}
	return keepers
}

// uniqueSortedHashes returns subjectHash plus extra hashes, skipping empties
// and duplicates, sorted so advisory locks are taken in a stable order.
func uniqueSortedHashes(subjectHash string, extra []string) []string {
	seen := make(map[string]struct{}, 1+len(extra))
	out := make([]string, 0, 1+len(extra))
	add := func(h string) {
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	add(subjectHash)
	for _, h := range extra {
		add(h)
	}
	sort.Strings(out)
	return out
}
