package main

import (
	"net/http"

	"github.com/clbi/emergencycompany/internal/backupstatus"
)

// backupAPI är sidan Backup i GUI:t (ADR 0014): senaste backup per
// arbetslast, backupdisken, molnkopian och återställningsprovet.
func backupAPI(st *backupstatus.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/backup", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResponse(w, http.StatusOK, st.Get())
	})
	return mux
}
