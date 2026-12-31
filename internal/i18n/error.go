// SPDX-License-Identifier: AGPL-3.0-or-later

package i18n

import (
	"maps"
	"strings"
	"sync"
)

// Error is an error whose text is a catalog message, so that a package that
// does not know the interface language can report something a user reads.
// Error returns the English text; [Localizer.Err] returns the text in the
// language of the user.
type Error struct {
	id   string
	data map[string]any
}

// NewError returns an error with the text of message id, rendered with the
// optional template data. A value of data that is an error is translated
// too, and the one named "Error" is what the result unwraps to.
func NewError(id string, data ...map[string]any) error {
	e := &Error{id: id}
	if len(data) > 0 {
		e.data = data[0]
	}
	return e
}

// Replace returns err with the template value key replaced in its message and
// in the messages it quotes. Other errors are returned as they are.
func Replace(err error, key string, value any) error {
	e, ok := err.(*Error) //nolint:errorlint // only the message itself, not what it wraps
	if !ok {
		return err
	}
	data := maps.Clone(e.data)
	for k, v := range data {
		if sub, ok := v.(error); ok {
			data[k] = Replace(sub, key, value)
		}
	}
	if _, ok := data[key]; ok {
		data[key] = value
	}
	return &Error{id: e.id, data: data}
}

var english = sync.OnceValues(func() (*Localizer, error) { return New(Default) })

func (e *Error) Error() string {
	l, err := english()
	if err != nil {
		// The catalogs are embedded; failing to load them is a build defect.
		return e.id
	}
	return l.message(e)
}

// Unwrap returns the error that the message quotes, if any.
func (e *Error) Unwrap() error {
	err, _ := e.data["Error"].(error)
	return err
}

func (l *Localizer) message(e *Error) string {
	data := maps.Clone(e.data)
	for k, v := range data {
		if err, ok := v.(error); ok {
			data[k] = l.Err(err)
		}
	}
	return l.T(e.id, data)
}

// Err returns the text of err with every [Error] in it translated. Other
// text, such as that of the operating system or of a library, stays as it
// is.
func (l *Localizer) Err(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	switch e := any(err).(type) {
	case *Error:
		return l.message(e)
	case interface{ Unwrap() []error }:
		var lines, plain []string
		for _, sub := range e.Unwrap() {
			lines, plain = append(lines, l.Err(sub)), append(plain, sub.Error())
		}
		if strings.Join(plain, "\n") == text { // errors.Join
			return strings.Join(lines, "\n")
		}
	case interface{ Unwrap() error }:
		// "context: %w" keeps its context, which names a file or a key.
		if sub := e.Unwrap(); sub != nil {
			if prefix, ok := strings.CutSuffix(text, sub.Error()); ok {
				return prefix + l.Err(sub)
			}
		}
	}
	return text
}
