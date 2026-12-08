//go:build race

package node

// raceEnabled reports a -race build, as group/roster's does. The race
// detector slows CPU-bound work several times over, so tests that do
// much of it scale their limits (raceScale).
const raceEnabled = true
