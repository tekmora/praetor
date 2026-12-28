package agenthook

import "time"

const clockContextFormat = "2006-01-02 15:04:05 MST"

// hookTime uses the invocation's clock for context and compaction observations.
func hookTime(now func() time.Time) time.Time {
	if now == nil {
		now = time.Now
	}
	return now()
}

// clockContext states the local clock reading for the next turn.
func clockContext(now func() time.Time) string {
	return "clock: " + hookTime(now).In(time.Local).Format(clockContextFormat) +
		" (from the system clock; use this, never estimate)"
}
