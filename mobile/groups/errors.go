package groups

import (
	"context"
	"errors"
	"strings"

	"github.com/getlantern/warren/group/app"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/node"
)

// Error codes: every error a Client returns starts with one and ": ", so a
// caller across the bridge (where an error is just its message) can branch
// on it with ErrCode.
const (
	// CodeClosed: the Client was closed, ending the call.
	CodeClosed = "closed"
	// CodeTimeout: the call ran past its bound (Options.CallSeconds,
	// TransferSeconds), the network likely unreachable.
	CodeTimeout = "timeout"
	// CodeDirInUse: another Client has Options.Dir open.
	CodeDirInUse = "dir_in_use"
	// CodeAlreadyMember: this device already runs the group, as another
	// member (joining a group it's in, by another invite, say).
	CodeAlreadyMember = "already_member"
	// CodeUnsaved: nothing was signed, what this device signed before not
	// saved yet (the disk is full, say); retried every tick.
	CodeUnsaved = "unsaved"
	// CodeUnfinished: a group's create or join stopped before it was saved.
	CodeUnfinished = "unfinished"
	// CodeNotFound: no group with that ID, or no shared file.
	CodeNotFound = "not_found"
	// CodeInvalid: a bad argument (Options, a path, an invite link).
	CodeInvalid = "invalid"
	// CodeOther: anything else.
	CodeOther = "error"
)

// codedError is an error with its code first in its message.
type codedError struct {
	code string
	err  error
}

func (e *codedError) Error() string { return e.code + ": " + e.err.Error() }
func (e *codedError) Unwrap() error { return e.err }

func coded(code string, err error) error { return &codedError{code: code, err: err} }

// wrap gives err its code, nil staying nil.
func wrap(err error) error {
	var ce *codedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ce):
		return err
	case errors.Is(err, app.ErrClosed), errors.Is(err, context.Canceled):
		return coded(CodeClosed, err) // Close cancels the calls under way
	case errors.Is(err, context.DeadlineExceeded):
		return coded(CodeTimeout, err)
	case errors.Is(err, app.ErrDirInUse):
		return coded(CodeDirInUse, err)
	case errors.Is(err, app.ErrAlreadyMember):
		return coded(CodeAlreadyMember, err)
	case errors.Is(err, app.ErrUnsaved):
		return coded(CodeUnsaved, err)
	case errors.Is(err, app.ErrUnfinished):
		return coded(CodeUnfinished, err)
	case errors.Is(err, node.ErrNoAnnouncement):
		return coded(CodeNotFound, err)
	case errors.Is(err, join.ErrBadLink):
		return coded(CodeInvalid, err)
	}
	return coded(CodeOther, err)
}

// ErrCode is the code an error message from a Client starts with
// (CodeClosed, ...), or CodeOther if none.
func ErrCode(message string) string {
	code, _, ok := strings.Cut(message, ": ")
	if !ok {
		return CodeOther
	}
	switch code {
	case CodeClosed, CodeTimeout, CodeDirInUse, CodeAlreadyMember, CodeUnsaved, CodeUnfinished, CodeNotFound, CodeInvalid:
		return code
	}
	return CodeOther
}
