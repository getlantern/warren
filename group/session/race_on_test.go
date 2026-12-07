//go:build race

package session

// raceEnabled reports a -race build, as group/roster's does. The race
// detector slows CPU-bound work several times over, so a session over a
// large roster gets longer (raceScale).
const raceEnabled = true
