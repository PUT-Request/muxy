package auth

import (
	"testing"
	"time"
)

func TestHashVerify(t *testing.T) {
	h, err := HashPassword("correct-horse-123")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct-horse-123") {
		t.Fatal("should verify")
	}
	if VerifyPassword(h, "wrong") {
		t.Fatal("should not verify")
	}
	if VerifyPassword("", "x") || VerifyPassword(h, "") {
		t.Fatal("empty must fail")
	}
}

func TestTrackerLockout(t *testing.T) {
	tr := NewTracker(2, 60)
	ip := "1.2.3.4"
	tr.Fail(ip)
	if _, locked := tr.Locked(ip); locked {
		t.Fatal("should not lock after 1 fail")
	}
	tr.Fail(ip)
	d, locked := tr.Locked(ip)
	if !locked || d <= 0 {
		t.Fatal("should lock after 2 fails")
	}
	tr.Success(ip)
	if _, locked := tr.Locked(ip); locked {
		t.Fatal("success should clear lock")
	}
	_ = time.Now
}
