package facteur

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DMARC is an aggregate report, RFC 7489 appendix C: what one receiver saw
// arrive in the domain's name over a day or so.
type DMARC struct {
	Source   string
	Org      string `xml:"report_metadata>org_name"`
	ReportID string `xml:"report_metadata>report_id"`
	Begin    int64  `xml:"report_metadata>date_range>begin"`
	End      int64  `xml:"report_metadata>date_range>end"`
	Policy   struct {
		Domain string `xml:"domain"`
		ADKIM  string `xml:"adkim"`
		ASPF   string `xml:"aspf"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		Pct    string `xml:"pct"`
	} `xml:"policy_published"`
	Records []Record `xml:"record"`
}

// Record is one row: messages from one address, evaluated the same way.
type Record struct {
	SourceIP    string `xml:"row>source_ip"`
	Count       int    `xml:"row>count"`
	Disposition string `xml:"row>policy_evaluated>disposition"`
	DKIM        string `xml:"row>policy_evaluated>dkim"`
	SPF         string `xml:"row>policy_evaluated>spf"`
	Reasons     []struct {
		Type    string `xml:"type"`
		Comment string `xml:"comment"`
	} `xml:"row>policy_evaluated>reason"`
	HeaderFrom   string `xml:"identifiers>header_from"`
	EnvelopeFrom string `xml:"identifiers>envelope_from"`
	DKIMResults  []struct {
		Domain   string `xml:"domain"`
		Selector string `xml:"selector"`
		Result   string `xml:"result"`
	} `xml:"auth_results>dkim"`
	SPFResults []struct {
		Domain string `xml:"domain"`
		Result string `xml:"result"`
	} `xml:"auth_results>spf"`
}

// Passed says whether these messages passed DMARC: an aligned DKIM signature
// or an aligned SPF check, as the receiver evaluated it.
func (r Record) Passed() bool {
	return strings.EqualFold(r.DKIM, "pass") || strings.EqualFold(r.SPF, "pass")
}

// TLSRPT is an SMTP TLS report, RFC 8460: how the sessions of one sender to
// the domain's mail servers went over a day, and which ones failed and why.
type TLSRPT struct {
	Source   string
	Org      string `json:"organization-name"`
	ReportID string `json:"report-id"`
	Range    struct {
		Start time.Time `json:"start-datetime"`
		End   time.Time `json:"end-datetime"`
	} `json:"date-range"`
	Policies []struct {
		Policy struct {
			Type   string   `json:"policy-type"`
			String []string `json:"policy-string"`
			Domain string   `json:"policy-domain"`
			MX     []string `json:"mx-host"`
		} `json:"policy"`
		Summary struct {
			Success int `json:"total-successful-session-count"`
			Failure int `json:"total-failure-session-count"`
		} `json:"summary"`
		Failures []struct {
			ResultType string `json:"result-type"`
			SendingIP  string `json:"sending-mta-ip"`
			MX         string `json:"receiving-mx-hostname"`
			Count      int    `json:"failed-session-count"`
			Info       string `json:"additional-information"`
			Code       string `json:"failure-reason-code"`
		} `json:"failure-details"`
	} `json:"policies"`
}

// Mode is the MTA-STS mode named in the policy string the sender applied,
// "testing", "enforce" or "none"; empty when the report does not say.
func (t TLSRPT) Mode(i int) string {
	for _, line := range t.Policies[i].Policy.String {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(strings.ToLower(k)) == "mode" {
			return strings.TrimSpace(strings.ToLower(v))
		}
	}
	return ""
}

// ErrNotAReport is returned for a document that is neither kind.
var ErrNotAReport = errors.New("neither a DMARC aggregate report nor an SMTP TLS report")

// Parse reads one document as whichever of the two kinds it is. XML is read
// by encoding/xml, which never fetches or expands external entities: a report
// that declares one gains nothing by it.
func Parse(doc Document) (*DMARC, *TLSRPT, error) {
	data := bytes.TrimLeft(bytes.TrimPrefix(doc.Data, []byte("\xef\xbb\xbf")), " \t\r\n")
	switch {
	case len(data) > 0 && data[0] == '<':
		var d DMARC
		if err := xml.Unmarshal(data, &d); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", doc.Source, err)
		}
		if d.Policy.Domain == "" || d.ReportID == "" {
			return nil, nil, fmt.Errorf("%s: %w", doc.Source, ErrNotAReport)
		}
		d.Source = doc.Source
		return &d, nil, nil
	case len(data) > 0 && data[0] == '{':
		var t TLSRPT
		if err := json.Unmarshal(data, &t); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", doc.Source, err)
		}
		if t.ReportID == "" || len(t.Policies) == 0 {
			return nil, nil, fmt.Errorf("%s: %w", doc.Source, ErrNotAReport)
		}
		t.Source = doc.Source
		return nil, &t, nil
	}
	return nil, nil, fmt.Errorf("%s: %w", doc.Source, ErrNotAReport)
}
