package main

import (
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/plan"
)

// oldChoices are choices in the plan's questions that an older conductor saved in Swedish,
// before the GUI became English, with the English choice they correspond to. Answers in
// company.yaml are translated by company.NewAnswer.
var oldChoices = map[string]string{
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
	"Ja, med passkey via företagets inloggning":             m365tenant.PasskeyYes,
	"Nej, med egna lösenord i Microsoft 365":                m365tenant.PasskeyNo,
	"Windows 11 (engelska, kräver licens)":                  dlWindows11,
	"Windows 11 Enterprise Evaluation (engelska, 90 dagar)": dlEval,
	"Nej, jag anger ISO:n själv":                            dlOwn,
	"Ingen licens":                                          m365tenant.NoLicense,
	"hoppa över":                                            skipMedia,
}

// newAnswer translates a saved answer to today's English choice.
func newAnswer(id, v string) string {
	if n, ok := oldChoices[v]; ok {
		return n
	}
	// The licence choice "SKU (5 of 10 free)" needs no translation: it is
	// matched on the SKU.
	return company.NewAnswer(id, v)
}

// oldAnswersStore translates states and answers that an older conductor
// saved in Swedish when the plan is loaded: the question IDs and the choices.
type oldAnswersStore struct{ plan.Store }

func (s oldAnswersStore) Load() (plan.Saved, error) {
	saved, err := s.Store.Load()
	if err != nil {
		return saved, err
	}
	answers := make(map[string]string, len(saved.Answers))
	for id, v := range saved.Answers {
		id = company.QuestionID(id)
		answers[id] = newAnswer(id, v)
	}
	saved.Answers = answers
	if saved.Asked != nil {
		asked := make(map[string]plan.Asked, len(saved.Asked))
		for id, a := range saved.Asked {
			id = company.QuestionID(id)
			for i, c := range a.Choices {
				a.Choices[i] = newAnswer(id, c)
			}
			asked[id] = a
		}
		saved.Asked = asked
	}
	return saved, nil
}
