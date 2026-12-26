package clientmgmt

import (
	"slices"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

func TestChatShortcut(t *testing.T) {
	s := &Server{ChatURL: "https://chatt.exempel.se"}
	want := []clientapi.Link{{Name: "Chat", URL: "https://chatt.exempel.se"}}
	for _, p := range []string{clientapi.Windows, clientapi.Darwin} {
		if got := s.chatShortcut(p); !slices.Equal(got, want) {
			t.Errorf("%s: %v", p, got)
		}
	}
	if got := s.chatShortcut(clientapi.Linux); got != nil {
		t.Errorf("Linux: %v", got)
	}
	if got := (&Server{}).chatShortcut(clientapi.Windows); got != nil {
		t.Errorf("without a chat: %v", got)
	}
}
