// Package logging gives all components structured logging (JSON via log/slog)
// and export to socd. Log entries are buffered on disk until socd can be reached, so that
// nothing is lost during the build-up before socd is deployed (see ADR 0004).
package logging

import (
	"context"
	"io"
	"log/slog"
	"time"
)

// Options controls a logger's behaviour.
type Options struct {
	// Component is the component's name, for example "dirigent" or "dns".
	// It becomes service.name in socd.
	Component string
	// Level is the lowest level that is logged. Default is Info.
	Level slog.Leveler
	// Output is where the JSON logs are written locally. Default is nowhere.
	Output io.Writer
	// Exporter sends the logs on to socd. Can be nil.
	Exporter *Exporter
}

// New creates a logger that writes JSON to Output and puts each entry in
// Exporter.
func New(opts Options) *slog.Logger {
	if opts.Level == nil {
		opts.Level = slog.LevelInfo
	}
	if opts.Output == nil {
		opts.Output = io.Discard
	}
	h := &handler{
		local: slog.NewJSONHandler(opts.Output, &slog.HandlerOptions{Level: opts.Level}),
		level: opts.Level,
		exp:   opts.Exporter,
	}
	return slog.New(h).With("component", opts.Component)
}

type handler struct {
	local  slog.Handler
	level  slog.Leveler
	exp    *Exporter
	attrs  []slog.Attr // already qualified with group prefix
	prefix string
}

func (h *handler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.level.Level()
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	err := h.local.Handle(ctx, r)
	if h.exp == nil {
		return err
	}
	rec := Record{
		Time:  r.Time,
		Level: r.Level.String(),
		Msg:   r.Message,
		Attrs: map[string]any{},
	}
	if rec.Time.IsZero() {
		rec.Time = time.Now()
	}
	for _, a := range h.attrs {
		addAttr(rec.Attrs, "", a)
	}
	r.Attrs(func(a slog.Attr) bool {
		addAttr(rec.Attrs, h.prefix, a)
		return true
	})
	if xerr := h.exp.Write(rec); xerr != nil && err == nil {
		err = xerr
	}
	return err
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	n := *h
	n.local = h.local.WithAttrs(as)
	n.attrs = append([]slog.Attr(nil), h.attrs...)
	for _, a := range as {
		a.Key = h.prefix + a.Key
		n.attrs = append(n.attrs, a)
	}
	return &n
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	n := *h
	n.local = h.local.WithGroup(name)
	n.prefix = h.prefix + name + "."
	return &n
}

func addAttr(m map[string]any, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, g := range v.Group() {
			addAttr(m, p, g)
		}
		return
	}
	if a.Key == "" {
		return
	}
	m[prefix+a.Key] = v.Any()
}
