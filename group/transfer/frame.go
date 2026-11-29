package transfer

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/getlantern/warren/group/content"
)

// Message kinds.
const (
	kindInventory byte = iota + 1 // the blobs a side holds, in part or whole
	kindInterest                  // asks for a blob's bitfield, and its updates
	kindBitfield                  // the pieces of a blob a side holds
	kindHave                      // a piece a side came to hold since
	kindRequest                   // asks for a piece, under a request ID
	kindCancel                    // withdraws a request
	kindPiece                     // a piece, with its proof, answering a request
	kindNotHave                   // a request's piece isn't held after all
)

const (
	// MaxInventory bounds the blobs one inventory frame lists; more go in
	// further frames.
	MaxInventory = 4096
	// maxProof bounds a proof's hashes: a tree of MaxPieces leaves is 24
	// deep.
	maxProof = 32
	// inventoryEntry is an inventory entry's length: ID, size, piece size.
	inventoryEntry = 32 + 8 + 4
	// MaxFrame bounds a frame: the largest piece with its proof and
	// header, or the largest inventory.
	MaxFrame = 1 + 4 + 32 + 4 + 1 + maxProof*32 + content.MaxPieceSize + 16
)

// ErrFrame means a peer sent a malformed or oversized frame.
var ErrFrame = errors.New("transfer: malformed frame")

// writeFrame writes kind and body as one frame: their length, then them.
func writeFrame(w io.Writer, kind byte, body []byte) error {
	b := make([]byte, 4+1+len(body))
	binary.BigEndian.PutUint32(b, uint32(1+len(body)))
	b[4] = kind
	copy(b[5:], body)
	_, err := w.Write(b)
	return err
}

// readFrame reads one frame, refusing one over MaxFrame before reading it.
func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > MaxFrame {
		return 0, nil, ErrFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return b[0], b[1:], nil
}

// inventoryPages encodes blobs as inventory frames of at most MaxInventory
// each: a peer adds each page to what it knows.
func inventoryPages(blobs []content.Blob) [][]byte {
	var pages [][]byte
	for len(blobs) > MaxInventory {
		pages = append(pages, encodeInventory(blobs[:MaxInventory]))
		blobs = blobs[MaxInventory:]
	}
	return append(pages, encodeInventory(blobs))
}

func encodeInventory(blobs []content.Blob) []byte {
	blobs = blobs[:min(len(blobs), MaxInventory)]
	b := make([]byte, 4, 4+len(blobs)*inventoryEntry)
	binary.BigEndian.PutUint32(b, uint32(len(blobs)))
	for _, bl := range blobs {
		b = append(b, bl.ID[:]...)
		b = binary.BigEndian.AppendUint64(b, bl.Size)
		b = binary.BigEndian.AppendUint32(b, bl.PieceSize)
	}
	return b
}

// decodeInventory refuses an inventory over MaxInventory, of the wrong
// length, or naming an impossible blob.
func decodeInventory(b []byte) ([]content.Blob, error) {
	if len(b) < 4 {
		return nil, ErrFrame
	}
	n := binary.BigEndian.Uint32(b)
	if n > MaxInventory || len(b) != 4+int(n)*inventoryEntry {
		return nil, ErrFrame
	}
	out := make([]content.Blob, n)
	for k := range out {
		e := b[4+k*inventoryEntry:]
		copy(out[k].ID[:], e)
		out[k].Size = binary.BigEndian.Uint64(e[32:])
		out[k].PieceSize = binary.BigEndian.Uint32(e[40:])
		if _, err := content.Pieces(out[k].Size, out[k].PieceSize); err != nil {
			return nil, ErrFrame
		}
	}
	return out, nil
}

// decodeID reads a blob ID heading b, returning the rest.
func decodeID(b []byte) (content.ID, []byte, error) {
	var id content.ID
	if len(b) < 32 {
		return id, nil, ErrFrame
	}
	copy(id[:], b)
	return id, b[32:], nil
}

func encodeHave(id content.ID, i uint32) []byte {
	return binary.BigEndian.AppendUint32(append([]byte(nil), id[:]...), i)
}

func decodeHave(b []byte) (content.ID, uint32, error) {
	id, rest, err := decodeID(b)
	if err != nil || len(rest) != 4 {
		return id, 0, ErrFrame
	}
	return id, binary.BigEndian.Uint32(rest), nil
}

func encodeRequest(req uint32, id content.ID, i uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, req)
	b = append(b, id[:]...)
	return binary.BigEndian.AppendUint32(b, i)
}

func decodeRequest(b []byte) (uint32, content.ID, uint32, error) {
	if len(b) != 4+32+4 {
		return 0, content.ID{}, 0, ErrFrame
	}
	var id content.ID
	copy(id[:], b[4:])
	return binary.BigEndian.Uint32(b), id, binary.BigEndian.Uint32(b[36:]), nil
}

func encodeReq(req uint32) []byte { return binary.BigEndian.AppendUint32(nil, req) }

func decodeReq(b []byte) (uint32, error) {
	if len(b) != 4 {
		return 0, ErrFrame
	}
	return binary.BigEndian.Uint32(b), nil
}

func encodePiece(req uint32, id content.ID, i uint32, proof []content.Hash, data []byte) []byte {
	b := make([]byte, 0, 4+32+4+1+len(proof)*32+len(data))
	b = binary.BigEndian.AppendUint32(b, req)
	b = append(b, id[:]...)
	b = binary.BigEndian.AppendUint32(b, i)
	b = append(b, byte(len(proof)))
	for _, h := range proof {
		b = append(b, h[:]...)
	}
	return append(b, data...)
}

type piece struct {
	req   uint32
	id    content.ID
	i     uint32
	proof []content.Hash
	data  []byte
}

func decodePiece(b []byte) (piece, error) {
	var p piece
	if len(b) < 4+32+4+1 {
		return p, ErrFrame
	}
	p.req = binary.BigEndian.Uint32(b)
	copy(p.id[:], b[4:])
	p.i = binary.BigEndian.Uint32(b[36:])
	np := int(b[40])
	b = b[41:]
	if np > maxProof || len(b) < np*32 {
		return p, ErrFrame
	}
	p.proof = make([]content.Hash, np)
	for k := range p.proof {
		copy(p.proof[k][:], b[k*32:])
	}
	p.data = b[np*32:]
	return p, nil
}
