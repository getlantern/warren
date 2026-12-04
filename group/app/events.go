package app

// Event kinds, as Event.Kind carries them: plain strings, so a binding can
// pass them on as they are.
const (
	// EventMessage: a member's log has a new entry (Author, Seq): a post or
	// a shared file. This device's own entries are reported too.
	EventMessage = "message"
	// EventMembers: the roster changed (a member added, removed, or its
	// role changed).
	EventMembers = "members"
	// EventWithdrawn: an entry the app was shown should no longer be
	// (Author, Seq): its author was removed past it, its log forked, or
	// its epoch stopped counting (Message.Withheld).
	EventWithdrawn = "withdrawn"

	// EventHeldDropped: a post held from the last session could never be
	// appended (this member's log forked, it may no longer post) and was
	// dropped.
	EventHeldDropped = "held-dropped"
	// EventSaveFailed: what this device just signed couldn't be saved (the
	// disk is full, say). Nothing more is signed (ErrUnsaved) until a save,
	// retried at every tick, succeeds.
	EventSaveFailed = "save-failed"
)

// Event is something that changed in a group.
type Event struct {
	Kind   string
	Group  string // Group.ID
	Author string // the entry's author, as Member.Key; for messages
	Seq    uint64 // the entry's sequence number; for messages
}
