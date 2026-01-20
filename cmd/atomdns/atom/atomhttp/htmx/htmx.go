package htmx

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/global"
	"codeberg.org/miekg/dns/cmd/atomdns/internal/dnszone"
)

type Handler struct {
	Global *global.Global
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

func (h *Handler) handleAPIZone(w http.ResponseWriter, r *http.Request, origin string) {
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

func (h *Handler) listZones(w http.ResponseWriter, r *http.Request) {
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

func (h *Handler) handleZone(w http.ResponseWriter, r *http.Request, origin string) {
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
		"urlquery":        template.URLQueryEscaper,
	}
	tmpl := template.Must(template.New("zone").Funcs(funcMap).Parse(layoutHTML + zoneHTML + nodesHTML))
	tmpl.Execute(w, map[string]any{"Origin": origin, "Nodes": nodes})
}

func (h *Handler) addRecord(w http.ResponseWriter, r *http.Request, z dnszone.Interface) {
	name := r.FormValue("name")
	typ := r.FormValue("type")
	ttl := r.FormValue("ttl")
	content := r.FormValue("content")

	if !strings.HasSuffix(name, ".") {
		name = name + "." + z.Origin()
	}

	rrStr := fmt.Sprintf("%s %s %s %s", name, ttl, typ, content)
	rr, err := dns.New(rrStr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	z.Set(&dnszone.Node{Name: rr.Header().Name, RRs: []dns.RR{rr}})
	z.Save()

	h.renderNodes(w, z)
}

func (h *Handler) deleteRecord(w http.ResponseWriter, r *http.Request, z dnszone.Interface) {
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

func (h *Handler) renderNodes(w http.ResponseWriter, z dnszone.Interface) {
	nodes := []*dnszone.Node{}
	z.Walk(func(n *dnszone.Node) bool {
		nodes = append(nodes, n)
		return true
	})
	funcMap := template.FuncMap{
		"dnsTypeToString": dnsTypeToString,
		"dnsRRToType":     dns.RRToType,
		"rrContent":       rrContent,
		"urlquery":        template.URLQueryEscaper,
	}
	tmpl := template.Must(template.New("nodes").Funcs(funcMap).Parse(nodesHTML))
	tmpl.Execute(w, map[string]any{"Nodes": nodes, "Origin": z.Origin()})
}

const layoutHTML = `
<!DOCTYPE html>
<html>
<head>
    <title>AtomDNS HTMX</title>
    <script src="https://unpkg.com/htmx.org@1.9.10"></script>
    <style>
        body { font-family: sans-serif; margin: 2em; }
        table { border-collapse: collapse; width: 100%; }
        th, td { border: 1px solid #ccc; padding: 0.5em; text-align: left; }
        th { background: #eee; }
        .form-group { margin-bottom: 1em; }
    </style>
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
    <form hx-post="/htmx/zone/{{.Origin}}" hx-target="#record-table-body">
        <input type="text" name="name" placeholder="Name (e.g. www.example.org.)" required>
        <input type="number" name="ttl" placeholder="TTL" value="3600" required>
        <select name="type">
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="CNAME">CNAME</option>
            <option value="TXT">TXT</option>
            <option value="MX">MX</option>
        </select>
        <input type="text" name="content" placeholder="Content" required>
        <button type="submit">Add</button>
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
    <tbody id="record-table-body">
        {{template "nodes" .}}
    </tbody>
</table>
{{end}}
`

const nodesHTML = `
{{define "nodes"}}
{{$origin := .Origin}}
{{range .Nodes}}
    {{range .RRs}}
    <tr>
        <td>{{.Header.Name}}</td>
        <td>{{dnsRRToType . | dnsTypeToString}}</td>
        <td>{{.Header.TTL}}</td>
        <td>{{rrContent .}}</td>
        <td>
            <button hx-delete="/htmx/zone/{{$origin}}?name={{.Header.Name|urlquery}}&rr={{.String|urlquery}}" hx-target="closest tr" hx-swap="outerHTML">Delete</button>
        </td>
    </tr>
    {{end}}
{{end}}
{{end}}
`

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
