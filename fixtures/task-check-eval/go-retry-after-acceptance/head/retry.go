package fetch

import (
	"net/http"
	"strconv"
	"time"
)

// RetryDelay says how long to wait before asking again after a response, and whether to ask again.
// A 429 or a 503 with a Retry-After in seconds is waited out, up to maxWait. A date is not parsed yet: the wait is then one second.
func RetryDelay(resp *http.Response, maxWait time.Duration) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	header := resp.Header.Get("Retry-After")
	seconds, err := strconv.Atoi(header)
	if err != nil || seconds < 0 {
		return time.Second, true
	}
	wait := time.Duration(seconds) * time.Second
	if wait > maxWait {
		return maxWait, true
	}
	return wait, true
}
