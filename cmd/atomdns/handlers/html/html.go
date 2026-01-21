package html

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/global"
	"codeberg.org/miekg/dns/cmd/atomdns/internal/dnszone"
)

type HTML struct {
	Global *global.Global
}

// HandlerFunc implements the handlers.Handler interface.
func (h *HTML) HandlerFunc(next dns.HandlerFunc) dns.HandlerFunc {
	return nil
}

func (h *HTML) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/htmx")
	switch {
	case path == "" || path == "/":
		h.listZones(w, r)
	case strings.HasPrefix(path, "/zone/"):
		h.handleZone(w, r, strings.TrimPrefix(path, "/zone/"))
	case strings.HasPrefix(path, "/api/zone/"):
		h.handleAPIZone(w, r, strings.TrimPrefix(path, "/api/zone/"))
	default:
		http.NotFound(w, r)
	}
}

func (h *HTML) handleAPIZone(w http.ResponseWriter, r *http.Request, origin string) {
	if !strings.HasSuffix(origin, ".") {
		origin += "."
	}
	zi, ok := h.Global.EditableZones[origin]
	if !ok {
		http.Error(w, "Zone not found", http.StatusNotFound)
		return
	}
	z := zi.(dnszone.Interface)

	type jsonRR struct {
		Name string `json:"name"`
		Type string `json:"type"`
		TTL  uint32 `json:"ttl"`
		Data string `json:"data"`
	}

	type jsonNode struct {
		Name string   `json:"name"`
		RRs  []jsonRR `json:"rrs"`
	}

	nodes := []jsonNode{}
	z.Walk(func(n *dnszone.Node) bool {
		jn := jsonNode{Name: n.Name, RRs: []jsonRR{}}
		for _, rr := range n.RRs {
			jn.RRs = append(jn.RRs, jsonRR{
				Name: rr.Header().Name,
				Type: dns.TypeToString[dns.RRToType(rr)],
				TTL:  rr.Header().TTL,
				Data: rrContent(rr),
			})
		}
		nodes = append(nodes, jn)
		return true
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(nodes)
}

func (h *HTML) listZones(w http.ResponseWriter, r *http.Request) {
	zones := []string{}
	for z := range h.Global.EditableZones {
		zones = append(zones, z)
	}
	funcMap := template.FuncMap{
		"dnsTypeToString": dnsTypeToString,
		"dnsRRToType":     dns.RRToType,
		"rrContent":       rrContent,
		"urlquery":        template.URLQueryEscaper,
	}
	tmpl := template.Must(template.New("zones").Funcs(funcMap).Parse(layoutHTML + listZonesHTML))
	tmpl.Execute(w, map[string]any{"Zones": zones})
}

func (h *HTML) handleZone(w http.ResponseWriter, r *http.Request, origin string) {
	if !strings.HasSuffix(origin, ".") {
		origin += "."
	}
	zi, ok := h.Global.EditableZones[origin]
	if !ok {
		http.Error(w, "Zone not found: "+origin, http.StatusNotFound)
		return
	}
	z := zi.(dnszone.Interface)

	if r.Method == http.MethodPost {
		h.addRecord(w, r, z)
		return
	}

	if r.Method == http.MethodDelete {
		h.deleteRecord(w, r, z)
		return
	}

	nodes := []*dnszone.Node{}
	z.Walk(func(n *dnszone.Node) bool {
		nodes = append(nodes, n)
		return true
	})

	funcMap := template.FuncMap{
		"dnsTypeToString": dnsTypeToString,
		"dnsRRToType":     dns.RRToType,
		"rrContent":       rrContent,
		"rrID":            rrID,
		"urlquery":        template.URLQueryEscaper,
	}
	tmpl := template.Must(template.New("zone").Funcs(funcMap).Parse(layoutHTML + zoneHTML + nodesHTML))
	tmpl.Execute(w, map[string]any{"Origin": origin, "Nodes": nodes})
}

// validateHostname checks if a hostname follows RFC 952, 1123, 1035, 2181 rules.
// We don't use dnsutil.IsName() here because it's too permissive - it allows any 8-bit
// characters that DNS can technically carry (like slashes, special chars), but we want
// to enforce proper hostname rules for zone file editing (letters, numbers, hyphens only).
func validateHostname(hostname string) error {
	// Check total length (253 chars max for FQDN without trailing dot, 255 with wire format overhead)
	if len(hostname) > 253 {
		return fmt.Errorf("hostname exceeds 253 characters (limit for DNS names)")
	}

	// Remove trailing dot for validation
	hostname = strings.TrimSuffix(hostname, ".")

	if hostname == "" {
		return fmt.Errorf("hostname cannot be empty")
	}

	labels := strings.Split(hostname, ".")
	for _, label := range labels {
		if len(label) == 0 {
			return fmt.Errorf("empty label in hostname")
		}
		if len(label) > 63 {
			return fmt.Errorf("label '%s' exceeds 63 characters", label)
		}

		// Check for valid characters: letters, numbers, hyphens
		for i, ch := range label {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') || ch == '-') {
				return fmt.Errorf("invalid character '%c' in label '%s'", ch, label)
			}

			// Can't start or end with hyphen
			if ch == '-' && (i == 0 || i == len(label)-1) {
				return fmt.Errorf("label '%s' cannot start or end with hyphen", label)
			}
		}
	}

	return nil
}

func (h *HTML) addRecord(w http.ResponseWriter, r *http.Request, z dnszone.Interface) {
	name := r.FormValue("name")
	typ := r.FormValue("type")
	ttl := r.FormValue("ttl")
	content := r.FormValue("content")
	previousRR := r.FormValue("previous_rr")
	previousID := r.FormValue("previous_id")

	if !strings.HasSuffix(name, ".") {
		name = name + "." + z.Origin()
	}

	// Validate hostname according to RFC rules
	if err := validateHostname(name); err != nil {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<div id="error-message" class="show" hx-swap-oob="true">Invalid hostname: %s</div>`, template.HTMLEscapeString(err.Error()))
		return
	}

	rrStr := fmt.Sprintf("%s %s %s %s", name, ttl, typ, content)
	rr, err := dns.New(rrStr)
	if err != nil {
		// Return 200 OK with error message in out-of-band swap so htmx processes it
		w.WriteHeader(http.StatusOK)

		// Clean up error message for user-friendly display
		errMsg := err.Error()
		// Remove "dns: bad TYPE TYPE: " prefix
		errMsg = strings.TrimPrefix(errMsg, "dns: ")
		if idx := strings.Index(errMsg, "bad "+typ+" "+typ+": "); idx >= 0 {
			errMsg = "Invalid " + typ + " record data: " + errMsg[idx+len("bad "+typ+" "+typ+": "):]
		}
		// Remove line/column info like " at line: 1:36"
		if idx := strings.Index(errMsg, " at line:"); idx >= 0 {
			errMsg = errMsg[:idx]
		}
		// Remove quotes around values
		errMsg = strings.ReplaceAll(errMsg, "\"", "")

		fmt.Fprintf(w, `<div id="error-message" class="show" hx-swap-oob="true">%s</div>`, template.HTMLEscapeString(errMsg))
		return
	}

	// If this is an update (previous_rr is set), delete the old one first
	if previousRR != "" {
		prevRR, err := dns.New(previousRR)
		if err == nil {
			z.Delete(prevRR.Header().Name, []dns.RR{prevRR})
		}
	}

	z.Set(&dnszone.Node{Name: rr.Header().Name, RRs: []dns.RR{rr}})
	z.Save()

	// Render just the new record as a single row (for the target)
	funcMap := template.FuncMap{
		"dnsTypeToString": dnsTypeToString,
		"dnsRRToType":     dns.RRToType,
		"rrContent":       rrContent,
		"rrID":            rrID,
		"urlquery":        template.URLQueryEscaper,
	}
	tmpl := template.Must(template.New("row").Funcs(funcMap).Parse(singleRowHTML))
	tmpl.Execute(w, map[string]any{"RR": rr, "Origin": z.Origin(), "OldID": previousID})
}

func (h *HTML) deleteRecord(w http.ResponseWriter, r *http.Request, z dnszone.Interface) {
	name := r.URL.Query().Get("name")
	rrStr := r.URL.Query().Get("rr")

	rr, err := dns.New(rrStr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	z.Delete(name, []dns.RR{rr})
	z.Save()
	w.WriteHeader(http.StatusOK)
}

// Helper functions for templates
func dnsTypeToString(t uint16) string {
	return dns.TypeToString[t]
}

func rrContent(rr dns.RR) string {
	s := rr.String()
	parts := strings.Fields(s)
	if len(parts) > 4 {
		return strings.Join(parts[4:], " ")
	}
	return s
}

func rrID(rr dns.RR) string {
	h := md5.Sum([]byte(rr.String()))
	return fmt.Sprintf("rr-%x", h)
}

const layoutHTML = `
<!DOCTYPE html>
<html>
<head>
    <title>AtomDNS HTMX</title>
    <script src="https://unpkg.com/htmx.org@1.9.10"></script>
    <style>
        body { font-family: sans-serif; margin: 2em; }
        table { border-collapse: collapse; width: 100%; margin-top: 2em; }
        th, td { border: 1px solid #ccc; padding: 0.5em; text-align: left; }
        th { background: #eee; }
        .form-group {
            margin-bottom: 2em;
            padding: 1.5em;
            background: #f9f9f9;
            border-radius: 8px;
            border: 1px solid #ddd;
        }
        .form-group h3 {
            margin-top: 0;
            margin-bottom: 1em;
            color: #333;
        }
        .form-row {
            display: grid;
            gap: 1em;
            margin-bottom: 1em;
        }
        .form-row:first-of-type {
            grid-template-columns: 2fr 1fr;
        }
        input[type="text"], input[type="number"], select, textarea {
            padding: 0.6em;
            border: 1px solid #ccc;
            border-radius: 4px;
            font-size: 1em;
            font-family: inherit;
        }
        textarea {
            font-family: 'Courier New', monospace;
            resize: vertical;
            width: 100%;
            box-sizing: border-box;
        }
        select {
            cursor: pointer;
        }
        button {
            padding: 0.7em 1.5em;
            background: #007bff;
            color: white;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 1em;
            font-weight: 500;
        }
        button:hover {
            background: #0056b3;
        }
        td button {
            padding: 0.4em 0.8em;
            font-size: 0.9em;
        }
        button[hx-delete] {
            background: #dc3545;
        }
        button[hx-delete]:hover {
            background: #c82333;
        }
        td:last-child {
            text-align: center;
        }
        nav {
            margin-bottom: 1em;
        }
        nav a {
            color: #007bff;
            text-decoration: none;
        }
        nav a:hover {
            text-decoration: underline;
        }
        #error-message {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
            border-radius: 4px;
            padding: 0.75em 1em;
            margin-bottom: 1em;
            display: none;
        }
        #error-message.show {
            display: block;
        }
        .field-label {
            display: block;
            margin-bottom: 0.3em;
            font-size: 0.85em;
            font-weight: 600;
            color: #555;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .full-width {
            width: 100%;
            box-sizing: border-box;
        }
    </style>
    <script>
        function editRR(btn) {
            const data = btn.dataset;
            document.querySelector('[name=name]').value = data.name;
            document.querySelector('[name=ttl]').value = data.ttl;
            document.getElementById('record-type').value = data.type;
            document.querySelector('[name=content]').value = data.content;
            document.getElementById('previous_rr').value = data.rr;
            document.getElementById('previous_id').value = data.previd;

            const submitBtn = document.getElementById('submit-btn');
            submitBtn.textContent = 'Update Record';

            document.getElementById('cancel-btn').style.display = 'inline-block';
        }

        function resetForm() {
            // Wait for partial form reset then clear custom fields
            setTimeout(() => {
                document.getElementById('previous_rr').value = '';
                document.getElementById('previous_id').value = '';
                document.getElementById('submit-btn').textContent = 'Add Record';
                document.getElementById('cancel-btn').style.display = 'none';
            }, 0);
        }
    </script>
</head>
<body>
    <h1>AtomDNS Management</h1>
    <nav><a href="/htmx/">Zones</a></nav>
    <hr>
    {{template "content" .}}
</body>
</html>
`

const listZonesHTML = `
{{define "content"}}
<h2>Zones</h2>
<ul>
    {{range .Zones}}
    <li><a href="/htmx/zone/{{.}}">{{.}}</a></li>
    {{end}}
</ul>
{{end}}
`

const zoneHTML = `
{{define "content"}}
<h2>Zone: {{.Origin}}</h2>
<div class="form-group">
    <h3>Add Record</h3>
    <div id="error-message"></div>
    <form hx-post="/htmx/zone/{{.Origin}}" hx-target="#record-table-body" hx-swap="beforeend" hx-on::after-request="const xhr = event.detail.xhr; if(xhr.responseText.includes('<tr')) { const errDiv = document.getElementById('error-message'); errDiv.classList.remove('show'); errDiv.textContent = ''; this.reset(); resetForm(); }">
        <input type="hidden" name="previous_rr" id="previous_rr">
        <input type="hidden" name="previous_id" id="previous_id">
        <div class="form-row">
            <div>
                <label class="field-label">Name</label>
                <input type="text" name="name" placeholder="Name (e.g. www.example.org.)" class="full-width" required>
            </div>
            <div>
                <label class="field-label">TTL</label>
                <input type="number" name="ttl" placeholder="TTL" value="3600" style="width: 12ch;" required>
            </div>
        </div>
        <div class="form-row">
            <div>
                <label class="field-label">Type</label>
                <select name="type" id="record-type" class="full-width">
                <optgroup label="Common Records">
                    <option value="A">A - IPv4 Address</option>
                    <option value="AAAA">AAAA - IPv6 Address</option>
                    <option value="CNAME">CNAME - Canonical Name</option>
                    <option value="MX">MX - Mail Exchange</option>
                    <option value="TXT">TXT - Text</option>
                    <option value="NS">NS - Name Server</option>
                    <option value="SOA">SOA - Start of Authority</option>
                    <option value="PTR">PTR - Pointer</option>
                    <option value="SRV">SRV - Service</option>
                    <option value="CAA">CAA - Certification Authority Authorization</option>
                </optgroup>
                <optgroup label="DNSSEC">
                    <option value="DNSKEY">DNSKEY - DNS Public Key</option>
                    <option value="RRSIG">RRSIG - Resource Record Signature</option>
                    <option value="NSEC">NSEC - Next Secure</option>
                    <option value="NSEC3">NSEC3 - Next Secure v3</option>
                    <option value="NSEC3PARAM">NSEC3PARAM - NSEC3 Parameters</option>
                    <option value="DS">DS - Delegation Signer</option>
                    <option value="CDS">CDS - Child DS</option>
                    <option value="CDNSKEY">CDNSKEY - Child DNSKEY</option>
                    <option value="TLSA">TLSA - TLS Authentication</option>
                    <option value="SMIMEA">SMIMEA - S/MIME Certificate Association</option>
                </optgroup>
                <optgroup label="Modern & Specialized">
                    <option value="SVCB">SVCB - Service Binding</option>
                    <option value="HTTPS">HTTPS - HTTPS Service Binding</option>
                    <option value="SSHFP">SSHFP - SSH Fingerprint</option>
                    <option value="CERT">CERT - Certificate</option>
                    <option value="NAPTR">NAPTR - Naming Authority Pointer</option>
                    <option value="LOC">LOC - Location</option>
                    <option value="DHCID">DHCID - DHCP Identifier</option>
                    <option value="URI">URI - Uniform Resource Identifier</option>
                    <option value="OPENPGPKEY">OPENPGPKEY - OpenPGP Key</option>
                    <option value="CSYNC">CSYNC - Child-to-Parent Synchronization</option>
                    <option value="ZONEMD">ZONEMD - Zone Message Digest</option>
                </optgroup>
                <optgroup label="Mail & SPF">
                    <option value="SPF">SPF - Sender Policy Framework</option>
                    <option value="DNAME">DNAME - Delegation Name</option>
                </optgroup>
                <optgroup label="Legacy & Experimental">
                    <option value="HINFO">HINFO - Host Information</option>
                    <option value="RP">RP - Responsible Person</option>
                    <option value="AFSDB">AFSDB - AFS Database</option>
                    <option value="X25">X25 - X.25 Address</option>
                    <option value="ISDN">ISDN - ISDN Address</option>
                    <option value="RT">RT - Route Through</option>
                    <option value="NSAPPTR">NSAP-PTR - NSAP Pointer</option>
                    <option value="PX">PX - Pointer to X.400</option>
                    <option value="GPOS">GPOS - Geographical Position</option>
                    <option value="KX">KX - Key Exchanger</option>
                    <option value="MB">MB - Mailbox</option>
                    <option value="MG">MG - Mail Group</option>
                    <option value="MINFO">MINFO - Mailbox Information</option>
                    <option value="MR">MR - Mail Rename</option>
                    <option value="MF">MF - Mail Forwarder</option>
                    <option value="MD">MD - Mail Destination</option>
                    <option value="TALINK">TALINK - Trust Anchor Link</option>
                    <option value="HIP">HIP - Host Identity Protocol</option>
                    <option value="NINFO">NINFO - Zone Status Information</option>
                    <option value="NID">NID - Node Identifier</option>
                    <option value="L32">L32 - Locator 32-bit</option>
                    <option value="L64">L64 - Locator 64-bit</option>
                    <option value="LP">LP - Locator Pointer</option>
                    <option value="EUI48">EUI48 - EUI-48 Address</option>
                    <option value="EUI64">EUI64 - EUI-64 Address</option>
                    <option value="UID">UID - User Identifier</option>
                    <option value="GID">GID - Group Identifier</option>
                    <option value="UINFO">UINFO - User Information</option>
                    <option value="WALLET">WALLET - Cryptocurrency Wallet</option>
                    <option value="AVC">AVC - Application Visibility and Control</option>
                    <option value="CLA">CLA - Certification Authority Restriction</option>
                    <option value="IPN">IPN - Interplanetary Name</option>
                </optgroup>
                <optgroup label="Special Use">
                    <option value="KEY">KEY - Public Key (obsolete, use DNSKEY)</option>
                    <option value="SIG">SIG - Signature (obsolete, use RRSIG)</option>
                    <option value="NXT">NXT - Next (obsolete, use NSEC)</option>
                    <option value="RKEY">RKEY - Resource Key</option>
                    <option value="TKEY">TKEY - Transaction Key</option>
                    <option value="TSIG">TSIG - Transaction Signature</option>
                    <option value="TA">TA - Trust Anchor</option>
                    <option value="DLV">DLV - DNSSEC Lookaside Validation</option>
                </optgroup>
            </select>
            </div>
        </div>
        <div class="form-row">
            <div>
                <label class="field-label">Data</label>
                <textarea name="content" placeholder="Record data (e.g., for MX: 10 mail.example.com.)" rows="3" required></textarea>
            </div>
        </div>
        <button type="submit" id="submit-btn">Add Record</button>
        <button type="reset" id="cancel-btn" style="display:none; background: #6c757d;" onclick="resetForm()">Cancel</button>
    </form>
</div>

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>TTL</th>
            <th>Content</th>
            <th>Actions</th>
        </tr>
    </thead>
    {{template "nodes" .}}
</table>
{{end}}
`

const nodesHTML = `
{{define "nodes"}}
<tbody id="record-table-body">
{{$origin := .Origin}}
{{range .Nodes}}
{{range .RRs}}
<tr id="{{rrID .}}">
    <td>{{.Header.Name}}</td>
    <td>{{dnsRRToType . | dnsTypeToString}}</td>
    <td>{{.Header.TTL}}</td>
    <td>{{rrContent .}}</td>
    <td>
        <button type="button"
            onclick="editRR(this)"
            data-name="{{.Header.Name}}"
            data-ttl="{{.Header.TTL}}"
            data-type="{{dnsRRToType . | dnsTypeToString}}"
            data-content="{{rrContent .}}"
            data-rr="{{.String}}"
            data-previd="{{rrID .}}">Edit</button>
        <button hx-delete="/htmx/zone/{{$origin}}?name={{.Header.Name|urlquery}}&rr={{.String|urlquery}}" hx-target="closest tr" hx-swap="outerHTML">Delete</button>
    </td>
</tr>
{{end}}
{{end}}
</tbody>
{{end}}
`

const singleRowHTML = `
<tr id="{{rrID .RR}}" {{if .OldID}}hx-swap-oob="outerHTML:#{{.OldID}}"{{end}}>
    <td>{{.RR.Header.Name}}</td>
    <td>{{dnsRRToType .RR | dnsTypeToString}}</td>
    <td>{{.RR.Header.TTL}}</td>
    <td>{{rrContent .RR}}</td>
    <td>
        <button type="button"
            onclick="editRR(this)"
            data-name="{{.RR.Header.Name}}"
            data-ttl="{{.RR.Header.TTL}}"
            data-type="{{dnsRRToType .RR | dnsTypeToString}}"
            data-content="{{rrContent .RR}}"
            data-rr="{{.RR.String}}"
            data-previd="{{rrID .RR}}">Edit</button>
        <button hx-delete="/htmx/zone/{{.Origin}}?name={{.RR.Header.Name|urlquery}}&rr={{.RR.String|urlquery}}" hx-target="closest tr" hx-swap="outerHTML">Delete</button>
    </td>
</tr>
`
