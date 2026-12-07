//go:build race

package session

// raceEnabled: the race detector slows CPU-bound work several times over,
// so a session over a large roster gets longer (raceScale).
const raceEnabled = true
