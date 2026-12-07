//go:build race

package node

// raceEnabled: the race detector slows CPU-bound work several times over,
// so tests that do much of it scale their limits (raceScale).
const raceEnabled = true
