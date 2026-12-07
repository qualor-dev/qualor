package fetch

import (
	"net/http"
	"testing"
	"time"
)

func response(status int, retryAfter string) *http.Response {
	h := http.Header{}
	if retryAfter != "" {
		h.Set("Retry-After", retryAfter)
	}
	return &http.Response{StatusCode: status, Header: h}
}

func TestWaitsForRetryAfterOnA429(t *testing.T) {
	wait, again := RetryDelay(response(429, "7"), time.Minute)
	if !again || wait != 7*time.Second {
		t.Fatalf("got %v %v", wait, again)
	}
}

func TestNeverWaitsLongerThanTheCap(t *testing.T) {
	wait, again := RetryDelay(response(503, "600"), 30*time.Second)
	if !again || wait != 30*time.Second {
		t.Fatalf("got %v %v", wait, again)
	}
}

func TestOtherStatusesAreNotRetried(t *testing.T) {
	if _, again := RetryDelay(response(404, ""), time.Minute); again {
		t.Fatal("a 404 must not be retried")
	}
}
