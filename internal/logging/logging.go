// Package logging ger alla komponenter strukturerad loggning (JSON via log/slog)
// och export till socd. Loggposter buffras på disk tills socd går att nå, så att
// inget går förlorat under uppbyggnaden innan socd är deployad (se ADR 0004).
package logging

import (
	"context"
	"io"
	"log/slog"
	"time"
)

// Options styr en loggers beteende.
type Options struct {
	// Component är komponentens namn, till exempel "dirigent" eller "dns".
	// Det blir service.name i socd.
	Component string
	// Level är lägsta nivå som loggas. Standard är Info.
	Level slog.Leveler
	// Output är dit JSON-loggarna skrivs lokalt. Standard är ingenstans.
	Output io.Writer
	// Exporter skickar loggarna vidare till socd. Kan vara nil.
	Exporter *Exporter
}

// New skapar en logger som skriver JSON till Output och lägger varje post i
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
	attrs  []slog.Attr // redan kvalificerade med grupprefix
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
