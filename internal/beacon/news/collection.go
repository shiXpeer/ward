package news

import (
	"context"
	"strings"
	"sync"
	"time"

	"shixpeer.com/ward/internal/snapshot"
)

type feedResult struct {
	items []snapshot.ThreatItem
	err   error
}

// A fixed worker pool and overall deadline bound network/memory pressure even
// when many publishers are down. Results remain in config order, never race order.
func loadFeeds(ctx context.Context, feeds []Feed, now time.Time, get func(context.Context, Feed) ([]snapshot.ThreatItem, error)) []feedResult {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out := make([]feedResult, len(feeds))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := ctx.Err(); err != nil {
					out[i].err = err
					continue
				}
				out[i].items, out[i].err = get(ctx, feeds[i])
			}
		}()
	}
	for i := range feeds {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out
}

// Keep reviewed checks even in a busy news cycle and cap each publisher in a
// first pass, then fill remaining space with the newest available stories.
func selectStories(items, reviewed []snapshot.ThreatItem, limit int) []snapshot.ThreatItem {
	core := map[string]bool{}
	for _, s := range reviewed {
		core[s.Source+"\x00"+s.ID] = true
	}
	chosen := make([]bool, len(items))
	count := 0
	for i, s := range items {
		if core[s.Source+"\x00"+s.ID] && count < limit {
			chosen[i] = true
			count++
		}
	}
	publishers := map[string]int{}
	for i, s := range items {
		if chosen[i] {
			continue
		}
		key := strings.ToLower(s.Publisher)
		if count < limit && publishers[key] < 4 {
			chosen[i] = true
			publishers[key]++
			count++
		}
	}
	for i := range items {
		if count < limit && !chosen[i] {
			chosen[i] = true
			count++
		}
	}
	out := make([]snapshot.ThreatItem, 0, count)
	for i, s := range items {
		if chosen[i] {
			out = append(out, s)
		}
	}
	return out
}
