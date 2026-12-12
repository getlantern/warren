package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/getlantern/warren/group/app"
)

// printer writes lines from the command loop and the App's event goroutine
// without interleaving them.
type printer struct {
	mu sync.Mutex
	w  io.Writer
}

func newPrinter(w io.Writer) *printer { return &printer{w: w} }

func (p *printer) printf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = fmt.Fprintf(p.w, format, args...)
}

// session is the command loop over one App: the group commands act on is
// the current one (use).
type session struct {
	out *printer

	mu  sync.Mutex
	a   *app.App
	cur *app.Group
}

func newSession(out *printer) *session { return &session{out: out} }

// attach gives the session its App, once Open returns: events can come
// before, while Open loads the groups.
func (s *session) attach(a *app.App) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a = a
	if gs := a.Groups(); len(gs) == 1 {
		s.cur = gs[0]
	}
}

func (s *session) app() *app.App {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.a
}

func (s *session) current() (*app.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return nil, errors.New("no current group: create, join or use one")
	}
	return s.cur, nil
}

func (s *session) setCurrent(g *app.Group) {
	s.mu.Lock()
	s.cur = g
	s.mu.Unlock()
}

// run reads commands from in, one a line, until quit or ctx ends. When in
// ends it keeps the device online until ctx does, so a scripted device
// stays to serve its group.
func (s *session) run(ctx context.Context, in io.Reader) error {
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
		if err := sc.Err(); err != nil {
			s.out.printf("! reading commands: %v\n", err)
		}
		close(lines)
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case line, ok := <-lines:
			if !ok {
				s.out.printf("no more commands: online until interrupted\n")
				lines = nil
				continue
			}
			quit, err := s.do(ctx, line)
			if err != nil {
				s.out.printf("! %v\n", err)
			}
			if quit {
				return nil
			}
		}
	}
}

const help = `commands:
  create NAME                 found a group, this device its owner
  join LINK NAME              join through an invite link, as NAME
  invite [USES] [TTL]         an invite link for the current group (1 use, 24h)
  groups                      list the groups; * marks the current one
  use ID                      make the group whose ID starts with ID current
  post TEXT                   post TEXT to the current group
  share PATH                  share a file with the current group
  messages                    list the current group's posts and files
  members                     list the current group's members
  sync                        sync with every member now, not at the next round
  fetch AUTHOR FILE OUT       fetch a shared file (ID prefixes) into OUT
  endrestore                  end a restore once caught up (see messages)
  status                      this device's role for the overlay
  quit                        close and exit
`

// commandTimeout bounds a command, so one stalled on the network gives the
// prompt back; fetch has longer, a file taking as long as it takes.
const commandTimeout = 2 * time.Minute

// do runs one command line, reporting whether it was quit.
func (s *session) do(ctx context.Context, line string) (bool, error) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return false, nil
	}
	if f[0] == "fetch" {
		return false, s.fetch(ctx, f[1:], line)
	}
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	a := s.app()
	switch f[0] {
	case "help", "?":
		s.out.printf("%s", help)
	case "quit", "exit":
		return true, nil
	case "status":
		s.out.printf("role: %v\n", a.Role())
		if m, ok := a.PortMapping(); ok {
			s.out.printf("port mapping: %s %v -> %d\n", m.Protocol, m.External, m.Internal)
		} else {
			s.out.printf("port mapping: none\n")
		}
	case "groups":
		s.list()
	case "create":
		if len(f) < 2 {
			return false, errors.New("create NAME")
		}
		g, err := a.Create(ctx, strings.Join(f[1:], " "))
		if err != nil {
			return false, err
		}
		s.setCurrent(g)
		s.out.printf("created %s %q\n", short(g.ID()), g.Name())
	case "join":
		if len(f) < 3 {
			return false, errors.New("join LINK NAME")
		}
		g, err := a.Join(ctx, f[1], strings.Join(f[2:], " "))
		if err != nil {
			return false, err
		}
		s.setCurrent(g)
		s.out.printf("joined %s %q as %s\n", short(g.ID()), g.Name(), short(g.Me()))
	case "use":
		if len(f) != 2 {
			return false, errors.New("use ID")
		}
		g, err := s.find(f[1])
		if err != nil {
			return false, err
		}
		s.setCurrent(g)
		s.out.printf("using %s %q\n", short(g.ID()), g.Name())
	case "invite":
		return false, s.invite(ctx, f[1:])
	case "post":
		g, err := s.current()
		if err != nil {
			return false, err
		}
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "post"))
		if text == "" {
			return false, errors.New("post TEXT")
		}
		queued, err := g.Post(ctx, []byte(text))
		if err != nil {
			return false, err
		}
		if queued {
			s.out.printf("held: it goes out once the group may post again\n")
		}
	case "share":
		return false, s.share(ctx, line)
	case "messages":
		return false, s.messages(ctx)
	case "members":
		return false, s.members(ctx)
	case "sync":
		g, err := s.current()
		if err != nil {
			return false, err
		}
		// Each sync is a new connection to every member, and a member takes
		// three a minute from one caller: syncing often locks a fetch out.
		if err := g.Node().SyncAll(ctx); err != nil {
			s.out.printf("! not reached: %v\n", err)
			s.out.printf("synced with the members reached\n")
		} else {
			s.out.printf("synced\n")
		}
	case "endrestore":
		g, err := s.current()
		if err != nil {
			return false, err
		}
		return false, g.EndRestore(ctx)
	default:
		return false, fmt.Errorf("unknown command %q (help lists them)", f[0])
	}
	return false, nil
}

func (s *session) list() {
	a := s.app()
	if a == nil {
		return
	}
	cur, _ := s.current()
	gs := a.Groups()
	slices.SortFunc(gs, func(x, y *app.Group) int { return strings.Compare(x.ID(), y.ID()) })
	if len(gs) == 0 {
		s.out.printf("no groups yet\n")
	}
	for _, g := range gs {
		mark := " "
		if g == cur {
			mark = "*"
		}
		restoring := ""
		if g.Restoring() {
			restoring = " (restoring: endrestore once caught up)"
		}
		s.out.printf("%s %s %q as %s%s\n", mark, short(g.ID()), g.Name(), short(g.Me()), restoring)
	}
}

func (s *session) find(prefix string) (*app.Group, error) {
	var found *app.Group
	for _, g := range s.app().Groups() {
		if strings.HasPrefix(g.ID(), prefix) {
			if found != nil {
				return nil, fmt.Errorf("%q names more than one group", prefix)
			}
			found = g
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no group %q", prefix)
	}
	return found, nil
}

func (s *session) invite(ctx context.Context, args []string) error {
	g, err := s.current()
	if err != nil {
		return err
	}
	uses, ttl := 1, 24*time.Hour
	if len(args) > 0 {
		if uses, err = strconv.Atoi(args[0]); err != nil {
			return fmt.Errorf("uses: %w", err)
		}
	}
	if len(args) > 1 {
		if ttl, err = time.ParseDuration(args[1]); err != nil {
			return fmt.Errorf("ttl: %w", err)
		}
	}
	link, err := g.Invite(ctx, uses, ttl)
	if err != nil {
		return err
	}
	s.out.printf("%s\n", link)
	return nil
}

func (s *session) share(ctx context.Context, line string) error {
	g, err := s.current()
	if err != nil {
		return err
	}
	path := expandHome(rest(line, 1))
	if path == "" {
		return errors.New("share PATH")
	}
	// Only a regular file: opening a FIFO blocks where neither the
	// command's timeout nor an interrupt reaches.
	if fi, err := os.Stat(path); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s isn't a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	id, queued, err := g.Share(ctx, f, []byte(filepath.Base(path)))
	if err != nil {
		return err
	}
	held := ""
	if queued {
		held = " (held: announced once the group may post again)"
	}
	s.out.printf("shared %s as %s%s\n", filepath.Base(path), short(id), held)
	return nil
}

func (s *session) messages(ctx context.Context) error {
	g, err := s.current()
	if err != nil {
		return err
	}
	ms, err := g.Messages(ctx)
	if err != nil {
		return err
	}
	if len(ms) == 0 {
		s.out.printf("no messages yet\n")
	}
	for _, m := range ms {
		s.out.printf("%s\n", describe(m))
	}
	return nil
}

// fileName is a shared file's name from its meta: the demo app writes
// {"name","type"} as JSON, groupdemo the bare name.
func fileName(meta []byte) string {
	var m struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(meta, &m) == nil && m.Name != "" {
		return m.Name
	}
	return string(meta)
}

func describe(m app.Message) string {
	if m.Withheld {
		return fmt.Sprintf("%s #%d (withheld: its epoch stopped counting)", short(m.Author), m.Seq)
	}
	w := ""
	if m.File != nil {
		return fmt.Sprintf("%s #%d file %q %d bytes, id %s%s", short(m.Author), m.Seq, fileName(m.File.Meta), m.File.Size, short(m.File.ID), w)
	}
	return fmt.Sprintf("%s #%d %s%s", short(m.Author), m.Seq, printable(string(m.Text)), w)
}

func (s *session) members(ctx context.Context) error {
	g, err := s.current()
	if err != nil {
		return err
	}
	ms, err := g.Members(ctx)
	if err != nil {
		return err
	}
	for _, m := range ms {
		me, seen := "", "never seen"
		if m.Me {
			me, seen = " (this device)", ""
		} else if !m.LastSeen.IsZero() {
			seen = "seen " + time.Since(m.LastSeen).Round(time.Second).String() + " ago"
		}
		s.out.printf("%s %q %s%s %s\n", short(m.Key), m.Name, m.Role, me, seen)
	}
	return nil
}

func (s *session) fetch(ctx context.Context, args []string, line string) error {
	g, err := s.current()
	if err != nil {
		return err
	}
	dst := expandHome(rest(line, 3))
	if len(args) < 3 || dst == "" {
		return errors.New("fetch AUTHOR FILE OUT")
	}
	ms, err := g.Messages(ctx)
	if err != nil {
		return err
	}
	var author, file string
	for _, m := range ms {
		if m.File != nil && !m.Withheld && strings.HasPrefix(m.Author, args[0]) && strings.HasPrefix(m.File.ID, args[1]) {
			if m.Author == author && m.File.ID == file {
				continue // shared twice: one blob
			}
			if file != "" {
				return errors.New("those prefixes name more than one file")
			}
			author, file = m.Author, m.File.ID
		}
	}
	if file == "" {
		return errors.New("no such shared file (messages lists them)")
	}
	fctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	r, err := g.Open(fctx, author, file)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	// Into a temporary file renamed over OUT once whole, so a fetch cut
	// short leaves neither a partial file nor a clobbered one.
	out, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	n, err := io.Copy(out, r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if fi, serr := os.Stat(dst); err == nil && serr == nil {
		err = os.Chmod(out.Name(), fi.Mode().Perm()) // replacing a file keeps its mode; a new one stays 0600, private as the group
	}
	if err == nil {
		err = os.Rename(out.Name(), dst)
	}
	if err != nil {
		_ = os.Remove(out.Name())
		return err
	}
	s.out.printf("fetched %d bytes into %s\n", n, dst)
	return nil
}

// event prints what changed, the entry's content for a new message.
func (s *session) event(e app.Event) {
	a := s.app()
	var g *app.Group
	if a != nil {
		g = a.Group(e.Group)
	}
	switch e.Kind {
	case app.EventMessage:
		// Content only once caught up: each lookup decrypts the whole
		// group, too much per entry while a restore brings them all.
		if g != nil && !g.Restoring() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ms, err := g.Messages(ctx)
			cancel()
			if err == nil {
				for _, m := range ms {
					if m.Author == e.Author && m.Seq == e.Seq {
						s.out.printf("[%s] %s\n", short(e.Group), describe(m))
						return
					}
				}
			}
		}
		s.out.printf("[%s] new entry %s #%d\n", short(e.Group), short(e.Author), e.Seq)
	case app.EventMembers:
		s.out.printf("[%s] members changed (members lists them)\n", short(e.Group))
	case app.EventWithdrawn:
		s.out.printf("[%s] withdrawn: %s #%d\n", short(e.Group), short(e.Author), e.Seq)
	case app.EventSaveFailed:
		s.out.printf("[%s] ! couldn't save: nothing more is posted until it can\n", short(e.Group))
	default:
		s.out.printf("[%s] %s\n", short(e.Group), e.Kind)
	}
}

// rest is line after its first n fields, spaces inside it kept.
func rest(line string, n int) string {
	s := strings.TrimSpace(line)
	for range n {
		i := strings.IndexFunc(s, unicode.IsSpace)
		if i < 0 {
			return ""
		}
		s = strings.TrimLeftFunc(s[i:], unicode.IsSpace)
	}
	return s
}

// expandHome expands a leading ~/ to the home directory, as a shell would.
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

// printable is text another member wrote, made safe for the terminal: what
// isn't printable (escape sequences, newlines that could forge a line, bidi
// overrides that reorder one) shown escaped.
func printable(text string) string {
	var b strings.Builder
	for _, r := range text {
		if !unicode.IsPrint(r) && r != ' ' { // controls, bidi overrides, zero-width, line separators
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// short is the first 8 characters of a hex ID, enough to tell them apart
// in a demo.
func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
