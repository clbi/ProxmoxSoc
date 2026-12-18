package syslog

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// MaxMessageSize is the largest message accepted on a stream.
const MaxMessageSize = 64 * 1024

// ErrTooLarge is returned when a framed message exceeds MaxMessageSize.
var ErrTooLarge = errors.New("syslog: message too large")

// Reader reads messages from a TCP stream framed per RFC 6587, with either
// octet counting ("123 <34>1 ...") or a trailing newline.
type Reader struct {
	r *bufio.Reader
}

// NewReader returns a Reader for the stream.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: bufio.NewReaderSize(r, 16*1024)}
}

// Next returns the next message, or io.EOF at the end of the stream.
func (r *Reader) Next() (string, error) {
	for {
		b, err := r.r.Peek(1)
		if err != nil {
			return "", err
		}
		if b[0] == '\n' || b[0] == '\r' {
			r.r.Discard(1)
			continue
		}
		if b[0] >= '1' && b[0] <= '9' {
			return r.octetCounted()
		}
		return r.line()
	}
}

func (r *Reader) octetCounted() (string, error) {
	lenStr, err := r.r.ReadString(' ')
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(lenStr[:len(lenStr)-1])
	if err != nil || n <= 0 {
		return "", fmt.Errorf("syslog: bad octet count %q", lenStr)
	}
	if n > MaxMessageSize {
		return "", ErrTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r.r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func (r *Reader) line() (string, error) {
	var out []byte
	for {
		chunk, isPrefix, err := r.r.ReadLine()
		if err != nil {
			if err == io.EOF && len(out) > 0 {
				return string(out), nil
			}
			return "", err
		}
		out = append(out, chunk...)
		if len(out) > MaxMessageSize {
			return "", ErrTooLarge
		}
		if !isPrefix {
			return string(out), nil
		}
	}
}
