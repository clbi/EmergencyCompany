package main

import (
	"net/http"

	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/httpjson"
)

// backupAPI is the Backup page in the GUI (ADR 0014): the latest backup per
// workload, the backup disk, the cloud copy and the restore test.
func backupAPI(st *backupstatus.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/backup", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, st.Get())
	})
	return mux
}
