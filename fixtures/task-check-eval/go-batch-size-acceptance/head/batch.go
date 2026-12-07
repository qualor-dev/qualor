package jobs

import "errors"

// MaxBatch is the most items one batch may hold.
const MaxBatch = 500

// Split cuts items into batches of at most size items each, in their original order.
func Split(items []string, size int) ([][]string, error) {
	if size < 1 || size > MaxBatch {
		return nil, errors.New("jobs: the batch size must be from 1 to 500")
	}
	var batches [][]string
	for start := 0; start < len(items); start += size {
		end := start + size
		if end > len(items) {
			end = len(items)
		}
		batches = append(batches, items[start:end])
	}
	return batches, nil
}
