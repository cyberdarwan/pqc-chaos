package probe

import (
	"context"
	"sync"
)

// ScanAll scans targets concurrently using a bounded worker pool and returns
// results in the exact same order as the input slice.
func ScanAll(ctx context.Context, targets []Target, concurrency int, opts Options) []Result {
	if len(targets) == 0 {
		return nil
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > len(targets) {
		concurrency = len(targets)
	}

	results := make([]Result, len(targets))
	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(concurrency)
	for range concurrency {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					results[idx] = Result{
						Target:      targets[idx].Raw,
						Addr:        targets[idx].Addr,
						Verdict:     VerdictUnreachable,
						FailureKind: "CANCELED",
						Diagnosis:   "Scan canceled before probe started",
					}
					continue
				}
				results[idx] = ScanTarget(ctx, targets[idx], opts)
			}
		}()
	}
	wg.Wait()
	return results
}
