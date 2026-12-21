package hostfw

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// List returns the host's tables in nftables, with the rules as nft prints them
// (without handles, so that the output stays the same until something changes).
func List(ctx context.Context) (agentapi.Firewall, error) {
	out, err := exec.CommandContext(ctx, "nft", "list", "tables").Output()
	if err != nil {
		return agentapi.Firewall{}, fmt.Errorf("nft list tables: %w", err)
	}
	return listTables(ctx, out, func(ctx context.Context, family, name string) ([]byte, error) {
		return exec.CommandContext(ctx, "nft", "list", "table", family, name).Output()
	})
}

func listTables(ctx context.Context, tables []byte, table func(ctx context.Context, family, name string) ([]byte, error)) (agentapi.Firewall, error) {
	var f agentapi.Firewall
	for _, l := range strings.Split(string(tables), "\n") {
		parts := strings.Fields(l)
		if len(parts) != 3 || parts[0] != "table" {
			continue
		}
		b, err := table(ctx, parts[1], parts[2])
		if err != nil {
			return f, fmt.Errorf("nft list table %s %s: %w", parts[1], parts[2], err)
		}
		f.Tables = append(f.Tables, agentapi.FirewallTable{Family: parts[1], Name: parts[2], Rules: string(bytes.TrimSpace(b))})
	}
	return f, nil
}
