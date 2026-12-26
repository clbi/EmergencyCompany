package clientmgmt

// The shortcut to the company chat (ADR 0042). The chat runs in the browser.

import "github.com/clbi/emergencycompany/internal/clientapi"

// chatShortcut gives the computer an icon for the chat. Linux has a bookmark in
// the browsers instead, from Environment.Links.
func (s *Server) chatShortcut(platform string) []clientapi.Link {
	if s.ChatURL == "" || platform == clientapi.Linux {
		return nil
	}
	return []clientapi.Link{{Name: "Chat", URL: s.ChatURL}}
}
