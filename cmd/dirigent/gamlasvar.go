package main

import (
	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
)

// gamlaVal är val i planens frågor som en äldre dirigent sparade på svenska,
// innan GUI:t blev engelskt, med det engelska valet de motsvarar. Svar i
// foretaget.yaml översätts av miljo.NyttSvar.
var gamlaVal = map[string]string{
	"Börja från blankt papper":                              startBlank,
	"Återställ från backup":                                 startRestore,
	"Backupdisken":                                          startFromDisk,
	"Molnkopian i S3-hinken":                                startFromCloud,
	"Disken sitter i":                                       "The disk is plugged in",
	"Dirigenten sitter i det nya nätet":                     "The conductor is in the new network",
	"Jag har skrivit ut nyckeln":                            backupKeyConfirmed,
	"Jag har loggat in":                                     "I have signed in",
	"Posten är inlagd":                                      "The record is added",
	"Posterna är inlagda":                                   "The records are added",
	"Jag gör det senare":                                    "I will do it later",
	"Ja, med passkey via företagets inloggning":             m365PasskeyYes,
	"Nej, med egna lösenord i Microsoft 365":                m365PasskeyNo,
	"Windows 11 (engelska, kräver licens)":                  dlWindows11,
	"Windows 11 Enterprise Evaluation (engelska, 90 dagar)": dlEval,
	"Nej, jag anger ISO:n själv":                            dlOwn,
	"Ingen licens":                                          noLicense,
	"hoppa över":                                            skipMedia,
}

// nyttSvar översätter ett sparat svar till dagens engelska val.
func nyttSvar(id, v string) string {
	if n, ok := gamlaVal[v]; ok {
		return n
	}
	// Licensvalet "SKU (5 av 10 lediga)" behöver inte översättas: det
	// matchas på SKU:n.
	return miljo.NyttSvar(id, v)
}

// gamlaSvarStore översätter tillstånd och svar som en äldre dirigent
// sparade på svenska när planen läses in.
type gamlaSvarStore struct{ plan.Store }

func (s gamlaSvarStore) Load() (plan.Saved, error) {
	saved, err := s.Store.Load()
	if err != nil {
		return saved, err
	}
	for id, v := range saved.Answers {
		saved.Answers[id] = nyttSvar(id, v)
	}
	for id, a := range saved.Asked {
		for i, c := range a.Choices {
			a.Choices[i] = nyttSvar(id, c)
		}
		saved.Asked[id] = a
	}
	return saved, nil
}
