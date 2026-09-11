// Package auth handles password hashing/verification and per-IP lockout.
package auth

import (
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

func VerifyPassword(hash, password string) bool {
	if hash == "" || password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// Tracker rate-limits auth attempts per remote IP.
type Tracker struct {
	mu       sync.Mutex
	fails    map[string]int
	locked   map[string]time.Time
	max      int
	lockSecs int
}

func NewTracker(maxAttempts, lockoutSeconds int) *Tracker {
	return &Tracker{
		fails:    map[string]int{},
		locked:   map[string]time.Time{},
		max:      maxAttempts,
		lockSecs: lockoutSeconds,
	}
}

func (t *Tracker) Locked(ip string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.locked[ip]
	if !ok {
		return 0, false
	}
	if d := time.Until(until); d > 0 {
		return d, true
	}
	delete(t.locked, ip)
	return 0, false
}

func (t *Tracker) Fail(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fails[ip]++
	if t.fails[ip] >= t.max {
		t.locked[ip] = time.Now().Add(time.Duration(t.lockSecs) * time.Second)
		t.fails[ip] = 0
	}
}

func (t *Tracker) Success(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.fails, ip)
	delete(t.locked, ip)
}
