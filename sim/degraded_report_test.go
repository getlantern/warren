package sim

import (
	"encoding/csv"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func maxProcs() int { return runtime.GOMAXPROCS(0) }

const (
	validationDoc = "../docs/validation-degraded-connectivity.md"
	validationDir = "../docs/validation/"
)

var validationScenarios = []string{"loss", "latency", "partition", "seedloss", "rebind"}

// tally accumulates one measurement over a group of trials.
type tally struct {
	n, ok int
	times []time.Duration
}

func (t *tally) add(m measure) {
	if !m.have {
		return
	}
	t.n++
	if m.ok {
		t.ok++
		t.times = append(t.times, m.took)
	}
}

func (t *tally) rate() string {
	if t.n == 0 {
		return "–"
	}
	return fmt.Sprintf("%d/%d (%.0f%%)", t.ok, t.n, 100*float64(t.ok)/float64(t.n))
}

// percentile is the nearest-rank percentile of the successful attempts.
func (t *tally) percentile(p float64) string {
	if len(t.times) == 0 {
		return "–"
	}
	slices.Sort(t.times)
	rank := int(p*float64(len(t.times))+0.999999) - 1
	d := t.times[min(max(rank, 0), len(t.times)-1)]
	if d < time.Second {
		return fmt.Sprintf("%d ms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2f s", d.Seconds())
}

func (t *tally) spread() string {
	if len(t.times) == 0 {
		return "–"
	}
	return t.percentile(0.50) + " / " + t.percentile(0.95)
}

type group struct {
	condition, nat                                      string
	join, announce, discover, connect, redial, recovery tally
	firstJoin, direct, relayed                          int
	dials                                               []int
	stages                                              map[string]int
}

// summarize renders the markdown tables for one scenario's trials, a row
// per condition and NAT pair in order of first appearance.
func summarize(trials []trial) string {
	var conditions, nats []string
	index := map[[2]string]*group{}
	for _, t := range trials {
		k := [2]string{t.condition, t.nat}
		g := index[k]
		if g == nil {
			g = &group{condition: t.condition, nat: t.nat, stages: map[string]int{}}
			index[k] = g
			if !slices.Contains(conditions, t.condition) {
				conditions = append(conditions, t.condition)
			}
			if !slices.Contains(nats, t.nat) {
				nats = append(nats, t.nat)
			}
		}
		for _, j := range []struct {
			m     measure
			calls int
		}{{t.providerJoin, t.providerJoinCalls}, {t.callerJoin, t.callerJoinCalls}} {
			g.join.add(j.m)
			if j.m.have && j.m.ok && j.calls == 1 {
				g.firstJoin++
			}
		}
		g.announce.add(t.announce)
		g.discover.add(t.discover)
		g.connect.add(t.connect)
		g.redial.add(t.redial)
		g.recovery.add(t.recovery)
		if t.connect.have && t.connect.ok {
			if t.relayed {
				g.relayed++
			} else {
				g.direct++
			}
		}
		if t.connect.have && !t.connect.ok {
			g.stages[t.stage]++
		}
		if t.dials > 0 {
			g.dials = append(g.dials, t.dials)
		}
	}
	var groups []*group
	for _, c := range conditions {
		for _, n := range nats {
			if g := index[[2]string{c, n}]; g != nil {
				groups = append(groups, g)
			}
		}
	}
	var b strings.Builder
	table := func(title, header string, has func(*group) bool, row func(*group) []string) {
		if !slices.ContainsFunc(groups, has) {
			return
		}
		cols := strings.Count(header, "|") + 1
		fmt.Fprintf(&b, "**%s**\n\n| Condition | NAT (provider/caller) | %s |\n|%s\n", title, header, strings.Repeat("---|", cols+2))
		for _, g := range groups {
			if has(g) {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", g.condition, g.nat, strings.Join(row(g), " | "))
			}
		}
		b.WriteString("\n")
	}
	table("Peer discovery",
		"Joined on first call | Joined within 60 s | Join p50 / p95 | Announced within 120 s | Announce p50 / p95 | Discovered, first dial | Discover p50 / p95",
		func(g *group) bool { return g.join.n+g.announce.n+g.discover.n > 0 },
		func(g *group) []string {
			first := "–"
			if g.join.n > 0 {
				first = fmt.Sprintf("%d/%d (%.0f%%)", g.firstJoin, g.join.n, 100*float64(g.firstJoin)/float64(g.join.n))
			}
			return []string{first, g.join.rate(), g.join.spread(), g.announce.rate(), g.announce.spread(), g.discover.rate(), g.discover.spread()}
		})
	table("Connection establishment",
		"Connected, first dial | Connect p50 / p95 | Direct / relayed | Connected within the redial window | Time with redials p50 / p95 | Dials (median / max) | First dial failed at",
		func(g *group) bool { return g.connect.n > 0 },
		func(g *group) []string {
			var stages []string
			for s, n := range g.stages {
				stages = append(stages, fmt.Sprintf("%s ×%d", s, n))
			}
			slices.Sort(stages)
			failed := "–"
			if len(stages) > 0 {
				failed = strings.Join(stages, "; ")
			}
			slices.Sort(g.dials)
			return []string{g.connect.rate(), g.connect.spread(), fmt.Sprintf("%d / %d", g.direct, g.relayed),
				g.redial.rate(), g.redial.spread(), fmt.Sprintf("%d / %d", g.dials[(len(g.dials)-1)/2], g.dials[len(g.dials)-1]), failed}
		})
	table("Recovery", "Recovered | Time to recover p50 / p95",
		func(g *group) bool { return g.recovery.n > 0 },
		func(g *group) []string { return []string{g.recovery.rate(), g.recovery.spread()} })
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func readTrials(path string) ([]trial, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 || !slices.Equal(rows[0], trialHeader) {
		return nil, fmt.Errorf("%s: unexpected header", path)
	}
	var out []trial
	for _, r := range rows[1:] {
		col := func(name string) string { return r[slices.Index(trialHeader, name)] }
		m := func(name string) measure {
			if col(name+"_ok") == "" {
				return measure{}
			}
			ms, _ := strconv.ParseInt(col(name+"_ms"), 10, 64)
			return measure{have: true, ok: col(name+"_ok") == "1", took: time.Duration(ms) * time.Millisecond}
		}
		t := trial{scenario: col("scenario"), condition: col("condition"), nat: col("nat"),
			providerJoin: m("provider_join"), callerJoin: m("caller_join"), announce: m("announce"),
			discover: m("discover"), connect: m("connect"), redial: m("redial"), recovery: m("recovery"),
			relayed: col("relayed") == "1", strategy: col("strategy"), stage: col("failure_stage")}
		t.seed, _ = strconv.ParseUint(col("seed"), 10, 64)
		t.providerJoinCalls, _ = strconv.Atoi(col("provider_join_calls"))
		t.callerJoinCalls, _ = strconv.Atoi(col("caller_join_calls"))
		t.dials, _ = strconv.Atoi(col("dials"))
		out = append(out, t)
	}
	return out, nil
}

// summaryRows are the rows of the document's summary table: a label and
// the conditions of one scenario it adds up.
var summaryRows = []struct {
	label, scenario string
	conditions      []string
}{
	{"Packet loss 0%", "loss", []string{lossConditions[0].name}},
	{"Packet loss 5%", "loss", []string{lossConditions[1].name}},
	{"Packet loss 20%", "loss", []string{lossConditions[2].name}},
	{"Packet loss 40%", "loss", []string{lossConditions[3].name}},
	{"40 ms round trip, with jitter", "latency", []string{latencyConditions[0].name}},
	{"300 ms round trip, with jitter", "latency", []string{latencyConditions[1].name}},
	{"1 s round trip, with jitter", "latency", []string{latencyConditions[2].name}},
	{"300 ms round trip and 20% loss", "latency", []string{latencyConditions[3].name}},
	{"Border closed 1 minute to 3 hours, both phones inside", "partition", []string{
		"cut +1m, domestic provider", "cut +10m, domestic provider", "cut +1h, domestic provider", "cut +3h, domestic provider"}},
	{"Border closed, new phone that knows only seeds abroad", "partition", []string{"cut +1h, new caller cold-starts from the seeds abroad"}},
	{"Border closed, phone restarting from a saved snapshot", "partition", []string{"cut +1h, caller restarts from a pre-cut snapshot"}},
	{"Border reopened 1 minute, provider abroad", "partition", []string{"reopened +1m, provider abroad"}},
	{"Border reopened 5 and 30 minutes, provider abroad", "partition", []string{"reopened +5m, provider abroad", "reopened +30m, provider abroad"}},
	{"2 of 4 seeds offline, cold start", "seedloss", []string{seedLossVariants[0]}},
	{"All seeds offline, phones already joined", "seedloss", []string{seedLossVariants[1]}},
	{"All seeds offline, cold start from the seed list", "seedloss", []string{seedLossVariants[2]}},
	{"All seeds offline, restart from a saved snapshot", "seedloss", []string{seedLossVariants[3]}},
	{"Provider, caller or both change address", "rebind", rebindVariants[:3]},
}

func summaryTable(byScenario map[string][]trial) (string, error) {
	var b strings.Builder
	b.WriteString("| Scenario | Discovery, first dial | Connection, first dial | Connection with redials |\n|---|---|---|---|\n")
	for _, row := range summaryRows {
		var discover, connect, redial tally
		for _, t := range byScenario[row.scenario] {
			if slices.Contains(row.conditions, t.condition) {
				discover.add(t.discover)
				connect.add(t.connect)
				redial.add(t.redial)
			}
		}
		if connect.n == 0 {
			return "", fmt.Errorf("summary row %q matches no trial", row.label)
		}
		fmt.Fprintf(&b, "| %s | %d/%d | %d/%d | %d/%d |\n", row.label, discover.ok, discover.n, connect.ok, connect.n, redial.ok, redial.n)
	}
	return b.String(), nil
}

// TestValidationDocMatchesData checks that every results table in the
// validation document is exactly what the committed raw trials summarize to.
// WARREN_VALIDATION_UPDATE_DOC=1 rewrites the tables instead.
func TestValidationDocMatchesData(t *testing.T) {
	raw, err := os.ReadFile(validationDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	update := os.Getenv("WARREN_VALIDATION_UPDATE_DOC") != ""
	block := func(name, want string) {
		open, end := "<!-- generated: "+name+" -->\n", "<!-- end generated: "+name+" -->"
		i := strings.Index(doc, open)
		j := strings.Index(doc, end)
		if i < 0 || j < i {
			t.Fatalf("%s has no generated block for %s", validationDoc, name)
		}
		if doc[i+len(open):j] != want {
			if !update {
				t.Errorf("the %s tables in %s differ from the data in %s; run with WARREN_VALIDATION_UPDATE_DOC=1", name, validationDoc, validationDir)
			}
			doc = doc[:i+len(open)] + want + doc[j:]
		}
	}
	byScenario := map[string][]trial{}
	for _, sc := range validationScenarios {
		trials, err := readTrials(validationDir + sc + ".csv")
		if err != nil {
			t.Fatal(err)
		}
		byScenario[sc] = trials
		block(sc, summarize(trials))
	}
	summary, err := summaryTable(byScenario)
	if err != nil {
		t.Fatal(err)
	}
	block("summary", summary)
	if update && doc != string(raw) {
		if err := os.WriteFile(validationDoc, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
