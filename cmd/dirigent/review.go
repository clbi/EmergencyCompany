package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/clbi/emergencycompany/internal/company"
)

// review is the conductor's check of a proposed version of company.yaml.
type review struct {
	// OK means that the change can be merged.
	OK          bool   `json:"ok"`
	Description string `json:"description"`
	// Changes are what the proposal changes on main, in plain text.
	Changes []string `json:"changes"`
	// Steps are the plan's steps that run again.
	Steps []string `json:"steps"`
	// Problems are why it cannot be merged.
	Problems []string `json:"problems"`
	// Notes are what the author should know, but that do not stop it.
	Notes []string `json:"notes"`

	// file is main with the change made.
	file []byte
}

func refused(description string, problems ...string) review {
	return review{Description: description, Problems: nonNil(problems), Changes: []string{}, Steps: []string{}, Notes: []string{}}
}

// review tries content, which was made from the commit base, on main as it is
// now: is it valid, does it clash with something changed since, can it be done
// in a running environment, and what runs again?
func (m *envStore) review(ctx context.Context, base string, content []byte) review {
	proposed, err := company.Parse(content)
	if err != nil {
		var invalid *company.ValidationError
		if errors.As(err, &invalid) {
			return refused("company.yaml is invalid", invalid.Problem...)
		}
		return refused("company.yaml is invalid", err.Error())
	}
	cur, head, err := m.current(ctx)
	if err != nil {
		return refused("company.yaml on main cannot be read", err.Error())
	}
	next := proposed
	if base != head {
		from := company.New()
		if base != "" {
			if from, err = m.repo.Load(ctx, base); err != nil {
				return refused("the version the change was made from cannot be read", err.Error())
			}
		}
		if next, err = company.Merge(from, proposed, cur); err != nil {
			var clash *company.Conflict
			if !errors.As(err, &clash) {
				return refused("the change does not fit with main", err.Error())
			}
			g := refused("It clashes with a change that has been made since")
			for _, p := range clash.Paths {
				g.Problems = append(g.Problems, p+" has been changed on main too")
			}
			return g
		}
		if content, err = next.Marshal(); err == nil {
			_, err = company.Parse(content)
		}
		if err != nil {
			return refused("the change does not fit with main", err.Error())
		}
	}
	changes := company.Diff(cur, next)
	g := refused("")
	g.file = content
	var fixed []string
	for _, c := range company.FixedChanges(changes) {
		fixed = append(fixed, c.Path)
		g.Problems = append(g.Problems, c.Description)
	}
	for _, c := range changes {
		g.Changes = append(g.Changes, c.Description)
	}
	if len(fixed) > 0 {
		g.Description = strings.Join(fixed, ", ") + " cannot be changed without reinstalling"
		return g
	}
	if m.eng != nil {
		g.Steps = nonNil(m.eng.AffectedTitles(change(cur, next, changes)))
	}
	g.OK = true
	switch {
	case len(changes) == 0:
		g.Description = "Nothing changes in the environment"
	case len(g.Steps) == 0:
		g.Description = "No steps need to run again"
	default:
		g.Description = strings.Join(g.Steps, ", ") + " run again"
	}
	return g
}

// reviewCommit is review for a branch.
func (m *envStore) reviewCommit(ctx context.Context, commit string) review {
	base, err := m.repo.MergeBase(ctx, company.Branch, commit)
	if err != nil {
		return refused("The branch does not start from main", "Make the change in a clone of this repo.")
	}
	if n, err := m.repo.Size(ctx, commit); err != nil {
		return refused("company.yaml is missing", "The branch has no company.yaml.")
	} else if n > maxFile {
		return refused("company.yaml is too large", fmt.Sprintf("It may be at most %d MB.", maxFile>>20))
	}
	content, err := m.repo.Read(ctx, commit)
	if err != nil {
		return refused("company.yaml cannot be read", err.Error())
	}
	g := m.review(ctx, base, content)
	if other, err := m.repo.OtherFiles(ctx, base, commit); err == nil && len(other) > 0 {
		if len(other) > 5 {
			other = append(other[:5], "and more")
		}
		g.Notes = append(g.Notes, "Only company.yaml is merged. These files are left out: "+strings.Join(other, ", "))
	}
	return g
}
