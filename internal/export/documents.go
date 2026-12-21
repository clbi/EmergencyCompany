package export

import (
	"archive/zip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Crisis documents: what the company wants at hand when everything else is
// down, for example the crisis plan and the insurance policy. They are
// collected by the guide in ec-export and are kept in the package next to the
// users. The conductor can publish the ones the company chooses on the
// intranet.

const (
	fileDocuments = "documents.json"
	dirDocuments  = "documents/"

	// MaxDocument is the largest size of one document.
	MaxDocument = 50 << 20
	// MaxDocuments is the largest total size, so that the package stays below
	// MaxSize together with everything else.
	MaxDocuments = 150 << 20
)

// Document is a crisis document in the package.
type Document struct {
	// ID is random and stays the same when the document is brought along to a
	// newer package.
	ID string `json:"id"`
	// Kind is the ID of one of DocumentKinds.
	Kind  string `json:"kind"`
	Title string `json:"title"`
	// Name is the file name, without directories.
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	Updated time.Time `json:"updated"`
	// Publish is the company's wish that all staff can read the document on the intranet.
	Publish bool `json:"publish"`
	// Data is the content. It is a file of its own in the package.
	Data []byte `json:"-"`
}

// DocumentKind is a kind of document that is good to have in a crisis.
type DocumentKind struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Help  string `json:"help"`
	// ForStaff says that the document is usually useful to all staff. It is
	// only a hint; nothing is published unless someone chooses it.
	ForStaff bool `json:"forStaff"`
	// Template is a start for those who have no document and write one in the guide.
	Template string `json:"template,omitempty"`
}

// KindOther is the kind of documents that fit nowhere else.
const KindOther = "other"

// DocumentKinds are the kinds the guide asks for, most important first.
var DocumentKinds = []DocumentKind{
	{ID: "crisis-plan", Title: "Crisis plan", ForStaff: true,
		Help:     "Who decides, who does what the first day, and how you reach each other when email and phones are down.",
		Template: "CRISIS PLAN\n\nWho leads the work (and who steps in if they are away):\n\nCrisis team, with role and mobile number:\n\nWhere we meet if the office or the network cannot be used:\n\nHow we inform the staff (text message, phone chain, notice at the entrance):\n\nWhat must work first, in order:\n1.\n2.\n3.\n"},
	{ID: "contacts", Title: "Contact list for a crisis",
		Help:     "Management, IT, insurance company, suppliers and authorities, with numbers that work without the company's own phone system.",
		Template: "CONTACTS IN A CRISIS\n\nManagement:\nIT manager:\nExternal IT support:\nInsurance company (incident number, policy number):\nInternet provider (customer number):\nBank:\nPolice:\nNational CERT (Sweden: CERT-SE):\nData protection authority (Sweden: IMY):\n"},
	{ID: "insurance", Title: "Insurance policy",
		Help: "The cyber insurance or business insurance, with the policy number. The insurer often wants a call before anything is reinstalled."},
	{ID: "manual-routines", Title: "How to work without IT", ForStaff: true,
		Help:     "Routines for taking orders, delivering, paying and clocking hours on paper until the systems are back.",
		Template: "WORKING WITHOUT IT\n\nOrders and customers:\n\nDeliveries and stock:\n\nInvoices and payments:\n\nHours and payroll:\n\nWhere the paper forms are:\n"},
	{ID: "incident-reporting", Title: "Reporting the incident",
		Help:     "Which authorities and customers must be told, by whom and how soon. A personal data breach usually has to be reported within 72 hours.",
		Template: "REPORTING THE INCIDENT\n\nPersonal data breach, within 72 hours (who reports, to whom):\n\nPolice report (who):\n\nInsurance company (who):\n\nOther authorities we must report to:\n\nCustomers and suppliers whose contracts require a report:\n"},
	{ID: "messages", Title: "Prepared messages",
		Help:     "Drafts for staff, customers and the press that can be sent the same day.",
		Template: "TO THE STAFF\n\n\nTO CUSTOMERS AND SUPPLIERS\n\n\nTO THE PRESS (and who may speak to them)\n\n"},
	{ID: "systems", Title: "Business systems and licences",
		Help:     "ERP, payroll, CAD and other programs: supplier, support number, customer number and licence.",
		Template: "BUSINESS SYSTEMS, most important first\n\nSystem:\nUsed for:\nSupplier and support number:\nCustomer number and licence:\nWhere the data and the backup are:\nHow long we manage without it:\n"},
	{ID: "backups", Title: "Backups and how to restore them",
		Help:     "Where the backups are, how old they may be, and how they are read back.",
		Template: "BACKUPS\n\nWhat is backed up:\nWhere the copies are, and which of them are offline:\nHow to restore (or who can):\nLatest tested restore:\n"},
	{ID: "internet", Title: "Internet provider and domain names",
		Help:     "Fixed IP addresses, gateway and support number for the internet connection, and who the domain names are registered with.",
		Template: "INTERNET CONNECTION\nProvider and support number:\nCustomer number:\nFixed IP addresses, mask and gateway:\n\nDOMAIN NAMES\nDomain:\nRegistrar:\nWho has the sign-in:\n"},
	{ID: "network", Title: "Network, firewall and VPN",
		Help: "Network diagram, firewall rules and port openings, Wi-Fi names, and VPN connections to suppliers and other offices."},
	{ID: "printers", Title: "Printers and equipment", ForStaff: true,
		Help: "Printers, time clocks, card readers and machines on the network: model, location and supplier."},
	{ID: "contracts", Title: "Important contracts",
		Help: "Support contracts, leases and customer contracts with promised response times or penalties."},
	{ID: "premises", Title: "Premises and safety", ForStaff: true,
		Help: "Evacuation plan, alarms, keys and access cards, and who to call about the building."},
	{ID: KindOther, Title: "Other documents",
		Help: "Anything else you would miss if the file server was gone tomorrow."},
}

// KindOf gives the kind with the ID, or KindOther.
func KindOf(id string) DocumentKind {
	i := slices.IndexFunc(DocumentKinds, func(k DocumentKind) bool { return k.ID == id })
	if i < 0 {
		i = len(DocumentKinds) - 1
	}
	return DocumentKinds[i]
}

// NewDocument checks and describes a document.
func NewDocument(kind, title, name string, data []byte) (Document, error) {
	if len(data) == 0 {
		return Document{}, errors.New("the document is empty")
	}
	if len(data) > MaxDocument {
		return Document{}, fmt.Errorf("the document is larger than %d MB", MaxDocument>>20)
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return Document{}, err
	}
	d := Document{ID: hex.EncodeToString(id), Kind: KindOf(kind).ID, Name: FileName(name)}
	d.SetTitle(title)
	d.SetData(data)
	return d, nil
}

// SetTitle sets the title, or the file name without its extension if it is empty.
func (d *Document) SetTitle(title string) {
	title = strings.Join(strings.Fields(strings.ToValidUTF8(title, "")), " ")
	if title == "" {
		title = strings.TrimSuffix(d.Name, path.Ext(d.Name))
	}
	d.Title = truncate(title, 200)
}

// SetData replaces the content.
func (d *Document) SetData(data []byte) {
	sum := sha256.Sum256(data)
	d.Data, d.Size, d.SHA256, d.Updated = data, int64(len(data)), hex.EncodeToString(sum[:]), time.Now().UTC().Truncate(time.Second)
}

// ContentType is the type to serve the document as.
func (d *Document) ContentType() string {
	switch ext := strings.ToLower(path.Ext(d.Name)); ext {
	case ".txt", ".md", ".csv":
		return "text/plain; charset=utf-8"
	case ".pdf":
		return "application/pdf"
	default:
		if t := mime.TypeByExtension(ext); t != "" {
			return t
		}
	}
	return "application/octet-stream"
}

// Disposition is the Content-Disposition header that saves the document as a
// file. Documents are never shown inside a page of ours, since an HTML or SVG
// file could run scripts there.
func (d *Document) Disposition() string {
	if v := mime.FormatMediaType("attachment", map[string]string{"filename": d.Name}); v != "" {
		return v
	}
	return "attachment"
}

// FileName makes a file name that can be used on Windows, Mac and Linux and
// has no directories.
func FileName(name string) string {
	name = strings.ToValidUTF8(name, "")
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"|?*`, r) {
			return '_'
		}
		return r
	}, name)
	name = strings.Trim(name, " .")
	if name == "" {
		return "document"
	}
	ext := path.Ext(name)
	if len(ext) > 20 {
		ext = ""
	}
	return truncate(strings.TrimSuffix(name, ext), 120) + ext
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Check checks a document that comes from somewhere else: a package or
// another machine. The ID and the checksum are used as file names.
func (d *Document) Check() error {
	if !validID(d.ID) || d.Name != FileName(d.Name) {
		return errors.New("a document has an invalid ID or name")
	}
	if len(d.Data) > MaxDocument {
		return fmt.Errorf("the document %q is larger than %d MB", d.Title, MaxDocument>>20)
	}
	sum := sha256.Sum256(d.Data)
	if hex.EncodeToString(sum[:]) != d.SHA256 {
		return fmt.Errorf("the document %q is damaged (wrong checksum)", d.Title)
	}
	return nil
}

func documentPath(d Document) string { return dirDocuments + d.ID + "-" + d.Name }

// validID says whether id is one that NewDocument gives. The conductor uses it
// as a file name.
func validID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 8 && id == strings.ToLower(id)
}

func writeDocuments(docs []Document, add func(string, []byte) error, addJSON func(string, any) error) error {
	if len(docs) == 0 {
		return nil
	}
	if err := CheckTotal(docs); err != nil {
		return err
	}
	if err := addJSON(fileDocuments, docs); err != nil {
		return err
	}
	for _, d := range docs {
		if err := add(documentPath(d), d.Data); err != nil {
			return err
		}
	}
	return nil
}

// CheckTotal says whether the documents fit in a package.
func CheckTotal(docs []Document) error {
	var total int64
	for _, d := range docs {
		total += d.Size
	}
	if total > MaxDocuments {
		return fmt.Errorf("the documents are larger than %d MB together", MaxDocuments>>20)
	}
	return nil
}

// readDocuments reads the documents. The package may come from anywhere, so
// names, sizes and checksums are checked.
func readDocuments(files map[string]*zip.File) ([]Document, error) {
	f, ok := files[fileDocuments]
	if !ok {
		return nil, nil
	}
	data, err := readFile(f, 4<<20)
	if err != nil {
		return nil, err
	}
	var docs []Document
	if err := json.Unmarshal(data, &docs); err != nil {
		return nil, fmt.Errorf("%s: %w", fileDocuments, err)
	}
	seen := map[string]bool{}
	var total int64
	for i := range docs {
		d := &docs[i]
		if !validID(d.ID) || seen[d.ID] || d.Name != FileName(d.Name) {
			return nil, fmt.Errorf("%s: document %d has an invalid ID or name", fileDocuments, i+1)
		}
		seen[d.ID] = true
		d.Kind = KindOf(d.Kind).ID
		d.SetTitle(d.Title)
		f, ok := files[documentPath(*d)]
		if !ok {
			return nil, fmt.Errorf("the document %q is missing in the package", d.Title)
		}
		if d.Data, err = readFile(f, MaxDocument); err != nil {
			return nil, err
		}
		if err := d.Check(); err != nil {
			return nil, err
		}
		d.Size = int64(len(d.Data))
		if total += d.Size; total > MaxDocuments {
			return nil, CheckTotal(docs[:i+1])
		}
	}
	return docs, nil
}

func readFile(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is too large", f.Name)
	}
	return data, nil
}
