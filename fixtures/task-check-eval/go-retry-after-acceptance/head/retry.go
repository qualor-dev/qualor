package fetch

import (
	"net/http"
	"strconv"
	"time"
)

// RetryDelay says how long to wait before asking again after a response, and whether to ask again.
// A 429 or a 503 with a Retry-After in seconds is waited out, up to maxWait. A date is waited out the same way, but only in the
// preferred form; see dateDelay.
func RetryDelay(resp *http.Response, maxWait time.Duration) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	header := resp.Header.Get("Retry-After")
	seconds, err := strconv.Atoi(header)
	if err != nil || seconds < 0 {
		return dateDelay(header, maxWait), true
	}
	wait := time.Duration(seconds) * time.Second
	if wait > maxWait {
		return maxWait, true
	}
	return wait, true
}

// dateDelay waits until an HTTP date in the preferred form ("Mon, 02 Jan 2006 15:04:05 GMT"), up to maxWait.
// The two obsolete date forms are not parsed yet: the wait for them, or for any other header, is one second.
func dateDelay(header string, maxWait time.Duration) time.Duration {
	date, err := time.Parse(http.TimeFormat, header)
	if err != nil {
		return time.Second
	}
	wait := time.Until(date)
	if wait < 0 {
		return 0
	}
	if wait > maxWait {
		return maxWait
	}
	return wait
}
