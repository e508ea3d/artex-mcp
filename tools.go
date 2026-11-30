package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// maxToolText caps one tool result so a large export or report does not flood
// the assistant's context; the cut is announced in the text.
const maxToolText = 200_000

type tool struct {
	Name        string
	Description string
	Schema      map[string]any
	ReadOnly    bool
	Run         func(ctx context.Context, api *apiClient, args map[string]any) (string, error)
}

var (
	severities   = []string{"critical", "high", "medium", "low"}
	statuses     = []string{"pending", "in_progress", "confirmed", "resolved", "fixed", "false_positive", "ignored", "duplicate", "risk_accepted"}
	reportStates = []string{"none", "submitted", "accepted", "rejected", "duplicate"}
)

// Wire types: the subset of the ARTEX DTOs (server/dto.go) this server renders.

type findingAsset struct {
	Type  string `json:"type"`
	Label string `json:"label"`
}

type trafficSnapshot struct {
	URL         string `json:"url"`
	Method      string `json:"method"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	ReqLen      int64  `json:"req_len"`
	RespLen     int64  `json:"resp_len"`
}

type trafficBinding struct {
	ID       string          `json:"id"`
	Role     string          `json:"role"`
	Note     string          `json:"note"`
	Snapshot trafficSnapshot `json:"snapshot"`
}

type finding struct {
	FindingID           string         `json:"finding_id"`
	Name                string         `json:"name"`
	VulnClass           string         `json:"vulnclass"`
	Severity            string         `json:"severity"`
	Status              string         `json:"status"`
	ReportState         string         `json:"report_state"`
	Summary             string         `json:"summary"`
	Evidence            string         `json:"evidence"`
	Report              string         `json:"report"`
	PoELevel            int            `json:"poe_level"`
	VerificationStatus  string         `json:"verification_status"`
	VerificationNote    string         `json:"verification_note"`
	Counterevidence     string         `json:"counterevidence"`
	ConfidenceRationale string         `json:"confidence_rationale"`
	ReportStale         bool           `json:"report_stale"`
	TrafficCount        int            `json:"traffic_count"`
	TaskID              string         `json:"task_id"`
	TaskDescription     string         `json:"task_description"`
	Assets              []findingAsset `json:"assets"`
	TS                  string         `json:"ts"`
}

func buildTools(allowWrite bool) []tool {
	filterProps := map[string]any{
		"severity":            enumProp("Only this severity.", severities),
		"status":              enumProp("Only this triage status.", statuses),
		"report_state":        enumProp("Only this reporting workflow stage.", reportStates),
		"verification_status": strProp("Only this verification state (e.g. verified, unverified)."),
		"vulnclass":           strProp("Only this vulnerability class (e.g. xss, sqli, idor)."),
		"task_id":             strProp("Only findings from this task id (see list_tasks)."),
		"q":                   strProp("Free-text search over name, summary and evidence."),
		"company":             strProp("Only findings in this company's scope (company id)."),
	}

	listProps := cloneProps(filterProps)
	listProps["sort"] = enumProp("Sort order; newest first by default.", []string{"newest", "severity"})
	listProps["page"] = intProp("Page number, starting at 1 (default 1).")
	listProps["limit"] = intProp("Findings per page, 1-200 (default 25).")

	exportProps := cloneProps(filterProps)
	exportProps["format"] = enumProp("md (one combined Markdown document, default), csv, or json.", []string{"md", "csv", "json"})
	exportProps["ids"] = map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Export exactly these finding ids instead of applying filters.",
	}
	exportProps["all"] = boolProp("Export every finding, ignoring filters.")

	tools := []tool{
		{
			Name:        "list_tasks",
			Description: "List ARTEX tasks (test runs) with status, goal progress and finding counts by severity. Use the task id to filter findings or to fetch a task report.",
			Schema:      objSchema(map[string]any{"company": strProp("Only tasks scoped to this company id.")}),
			ReadOnly:    true,
			Run:         runListTasks,
		},
		{
			Name:        "finding_stats",
			Description: "Aggregate counts over all findings (by severity, status, vulnerability class). Good first call for an overview.",
			Schema:      objSchema(map[string]any{"company": strProp("Only findings in this company's scope.")}),
			ReadOnly:    true,
			Run:         runFindingStats,
		},
		{
			Name:        "list_findings",
			Description: "Search and page through findings (vulnerabilities). Returns a compact line per finding: id, severity, status, name, affected assets, and a short summary. Use get_finding for details.",
			Schema:      objSchema(listProps),
			ReadOnly:    true,
			Run:         runListFindings,
		},
		{
			Name:        "get_finding",
			Description: "Full details of one finding: summary, evidence, the detailed report, verification state and proof-of-exploit level, affected assets, and the list of HTTP exchanges bound as evidence (read them with get_finding_traffic).",
			Schema:      objSchema(map[string]any{"id": strProp("The finding_id from list_findings.")}, "id"),
			ReadOnly:    true,
			Run:         runGetFinding,
		},
		{
			Name:        "get_finding_traffic",
			Description: "Read the captured HTTP request and response bound to a finding as evidence. Without side, returns the first 8 KB of both. With side, pages through that body from offset (8 KB per call; follow next_offset).",
			Schema: objSchema(map[string]any{
				"id":         strProp("The finding_id."),
				"binding_id": strProp("Evidence binding id, as listed by get_finding."),
				"side":       enumProp("Read only this side, paged.", []string{"request", "response"}),
				"offset":     intProp("Byte offset into that side's body (default 0)."),
			}, "id", "binding_id"),
			ReadOnly: true,
			Run:      runFindingTraffic,
		},
		{
			Name:        "get_finding_lineage",
			Description: "How a finding was reached: the exploration-graph path (goal → intents → facts → finding) the agents followed, with edges.",
			Schema:      objSchema(map[string]any{"id": strProp("The finding_id from list_findings.")}, "id"),
			ReadOnly:    true,
			Run:         runFindingLineage,
		},
		{
			Name:        "get_task_report",
			Description: "The Markdown penetration-test report ARTEX generates for one task: scope, asset counts, coverage and every finding with its proof strength.",
			Schema:      objSchema(map[string]any{"task_id": strProp("Task id from list_tasks.")}, "task_id"),
			ReadOnly:    true,
			Run:         runTaskReport,
		},
		{
			Name:        "export_findings",
			Description: "Export findings as one document (Markdown, CSV or JSON), either filtered, by explicit ids, or all. Use it when you need many findings in full at once.",
			Schema:      objSchema(exportProps),
			ReadOnly:    true,
			Run:         runExportFindings,
		},
	}
	if allowWrite {
		tools = append(tools, tool{
			Name:        "update_finding",
			Description: "Change a finding's triage status, severity or report state in ARTEX. Only call this when the user asked for the change.",
			Schema: objSchema(map[string]any{
				"id":           strProp("The finding_id to update."),
				"status":       enumProp("New triage status.", statuses),
				"severity":     enumProp("New severity.", severities),
				"report_state": enumProp("New reporting workflow stage.", reportStates),
			}, "id"),
			Run: runUpdateFinding,
		})
	}
	return tools
}

// ---- tool implementations ----

func runListTasks(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	q := url.Values{}
	setStr(q, args, "company", "company")
	raw, err := api.do(ctx, "GET", "/api/tasks", q, nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Tasks []struct {
			ID          string         `json:"id"`
			Name        string         `json:"name"`
			Description string         `json:"description"`
			Goal        string         `json:"goal"`
			Status      string         `json:"status"`
			CreatedAt   string         `json:"created_at"`
			CompletedAt string         `json:"completed_at"`
			GoalsTotal  int            `json:"goals_total"`
			GoalsMet    int            `json:"goals_met"`
			Findings    map[string]any `json:"findings"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("unexpected /api/tasks response: %w", err)
	}
	if len(resp.Tasks) == 0 {
		return "No tasks.", nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d task(s):\n", len(resp.Tasks))
	for _, t := range resp.Tasks {
		title := firstNonEmpty(t.Name, t.Description)
		fmt.Fprintf(&b, "\n- task %s [%s] %s\n", t.ID, t.Status, oneLine(title, 160))
		if t.Goal != "" && t.Goal != title {
			fmt.Fprintf(&b, "  goal: %s\n", oneLine(t.Goal, 200))
		}
		fmt.Fprintf(&b, "  goals met: %d/%d · created %s", t.GoalsMet, t.GoalsTotal, t.CreatedAt)
		if t.CompletedAt != "" {
			fmt.Fprintf(&b, " · completed %s", t.CompletedAt)
		}
		b.WriteString("\n")
		if counts := severityCounts(t.Findings); counts != "" {
			fmt.Fprintf(&b, "  findings: %s\n", counts)
		}
	}
	return b.String(), nil
}

func runFindingStats(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	q := url.Values{}
	setStr(q, args, "company", "company")
	raw, err := api.do(ctx, "GET", "/api/exploration/findings/stats", q, nil)
	if err != nil {
		return "", err
	}
	return prettyJSON(raw), nil
}

func runListFindings(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	q, err := findingFilterQuery(args)
	if err != nil {
		return "", err
	}
	if s := argStr(args, "sort"); s == "severity" {
		q.Set("sort", "severity")
	}
	page := clampInt(argInt(args, "page", 1), 1, math.MaxInt32)
	limit := clampInt(argInt(args, "limit", 25), 1, 200)
	q.Set("page", strconv.Itoa(page))
	q.Set("limit", strconv.Itoa(limit))
	raw, err := api.do(ctx, "GET", "/api/exploration/findings", q, nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Items []finding `json:"items"`
		Total int       `json:"total"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("unexpected findings response: %w", err)
	}
	if resp.Total == 0 {
		return "No findings match.", nil
	}
	var b strings.Builder
	first := (page-1)*limit + 1
	fmt.Fprintf(&b, "Findings %d-%d of %d (page %d):\n", first, first+len(resp.Items)-1, resp.Total, page)
	for _, f := range resp.Items {
		fmt.Fprintf(&b, "\n- [%s] #%s %s — status: %s", strings.ToUpper(f.Severity), f.FindingID, findingTitle(f), f.Status)
		if f.VerificationStatus != "" {
			fmt.Fprintf(&b, ", verification: %s", f.VerificationStatus)
		}
		if f.ReportState != "" && f.ReportState != "none" {
			fmt.Fprintf(&b, ", report: %s", f.ReportState)
		}
		b.WriteString("\n")
		if a := assetLabels(f.Assets, 3); a != "" {
			fmt.Fprintf(&b, "  assets: %s\n", a)
		}
		if f.TaskID != "" {
			fmt.Fprintf(&b, "  task %s", f.TaskID)
			if f.TaskDescription != "" {
				fmt.Fprintf(&b, ": %s", oneLine(f.TaskDescription, 80))
			}
			b.WriteString("\n")
		}
		if f.Summary != "" {
			fmt.Fprintf(&b, "  %s\n", oneLine(f.Summary, 240))
		}
	}
	if page*limit < resp.Total {
		fmt.Fprintf(&b, "\nMore available: call again with page=%d.\n", page+1)
	}
	return b.String(), nil
}

func runGetFinding(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	id, err := requireID(args)
	if err != nil {
		return "", err
	}
	raw, err := api.do(ctx, "GET", "/api/exploration/findings/"+id, nil, nil)
	if err != nil {
		return "", err
	}
	var f finding
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", fmt.Errorf("unexpected finding response: %w", err)
	}
	var traffic struct {
		Bindings []trafficBinding `json:"bindings"`
	}
	var trafficErr error
	if raw, trafficErr = api.do(ctx, "GET", "/api/exploration/findings/"+id+"/traffic", nil, nil); trafficErr == nil {
		trafficErr = json.Unmarshal(raw, &traffic)
	}
	return renderFinding(f, traffic.Bindings, trafficErr), nil
}

func runFindingTraffic(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	id, err := requireID(args)
	if err != nil {
		return "", err
	}
	bid := argStr(args, "binding_id")
	if n, err := strconv.ParseInt(bid, 10, 64); err != nil || n <= 0 {
		return "", errors.New("binding_id must be a positive id from get_finding")
	}
	path := "/api/exploration/findings/" + id + "/traffic/" + bid
	side := argStr(args, "side")
	if side == "" {
		raw, err := api.do(ctx, "GET", path, nil, nil)
		if err != nil {
			return "", err
		}
		var d struct {
			Binding  trafficBinding  `json:"binding"`
			Request  evidencePreview `json:"request"`
			Response evidencePreview `json:"response"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return "", fmt.Errorf("unexpected traffic response: %w", err)
		}
		s := d.Binding.Snapshot
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s → %d", s.Method, s.URL, s.Status)
		if d.Binding.Role != "" {
			fmt.Fprintf(&b, " (%s)", d.Binding.Role)
		}
		b.WriteString("\n")
		if d.Binding.Note != "" {
			fmt.Fprintf(&b, "%s\n", d.Binding.Note)
		}
		renderPreview(&b, "Request", d.Request)
		renderPreview(&b, "Response", d.Response)
		return truncate(b.String()), nil
	}
	if side != "request" && side != "response" {
		return "", errors.New("side must be request or response")
	}
	q := url.Values{"side": {side}, "offset": {strconv.Itoa(max(argInt(args, "offset", 0), 0))}, "length": {"8192"}}
	raw, err := api.do(ctx, "GET", path+"/body", q, nil)
	if err != nil {
		return "", err
	}
	var p evidencePreview
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", fmt.Errorf("unexpected traffic body response: %w", err)
	}
	var b strings.Builder
	renderPreview(&b, strings.ToUpper(side[:1])+side[1:], p)
	return b.String(), nil
}

type evidencePreview struct {
	Content    string `json:"content"`
	Offset     int64  `json:"offset"`
	Total      int64  `json:"total"`
	NextOffset int64  `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	Binary     bool   `json:"binary"`
}

func renderPreview(b *strings.Builder, title string, p evidencePreview) {
	fmt.Fprintf(b, "\n%s (bytes %d-%d of %d):\n```http\n%s\n```\n", title, p.Offset, p.NextOffset, p.Total, p.Content)
	if p.Truncated {
		fmt.Fprintf(b, "[more: call with side=%s offset=%d]\n", strings.ToLower(title), p.NextOffset)
	}
}

func runFindingLineage(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	id, err := requireID(args)
	if err != nil {
		return "", err
	}
	raw, err := api.do(ctx, "GET", "/api/exploration/findings/"+id+"/lineage", nil, nil)
	if err != nil {
		return "", err
	}
	return prettyJSON(raw), nil
}

func runTaskReport(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	task := argStr(args, "task_id")
	if task == "" {
		return "", errors.New("task_id is required")
	}
	raw, err := api.do(ctx, "GET", "/api/report", url.Values{"task": {task}}, nil)
	if err != nil {
		return "", err
	}
	return truncate(string(raw)), nil
}

func runExportFindings(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	q := url.Values{}
	switch argStr(args, "format") {
	case "", "md":
		q.Set("format", "md-single")
	case "csv":
		q.Set("format", "csv")
	case "json":
		q.Set("format", "json")
	default:
		return "", errors.New("format must be md, csv or json")
	}
	ids := argStrings(args, "ids")
	switch {
	case len(ids) > 0:
		for _, id := range ids {
			if _, err := strconv.ParseInt(id, 10, 64); err != nil {
				return "", fmt.Errorf("bad finding id %q", id)
			}
		}
		q.Set("scope", "selected")
		q.Set("ids", strings.Join(ids, ","))
	case argBool(args, "all"):
		q.Set("scope", "all")
	default:
		fq, err := findingFilterQuery(args)
		if err != nil {
			return "", err
		}
		for k, v := range fq {
			q[k] = v
		}
		q.Set("scope", "filtered")
	}
	raw, err := api.do(ctx, "GET", "/api/exploration/findings/export", q, nil)
	if err != nil {
		return "", err
	}
	return truncate(string(raw)), nil
}

func runUpdateFinding(ctx context.Context, api *apiClient, args map[string]any) (string, error) {
	id, err := requireID(args)
	if err != nil {
		return "", err
	}
	body := map[string]string{}
	for _, f := range []struct {
		key     string
		allowed []string
	}{{"status", statuses}, {"severity", severities}, {"report_state", reportStates}} {
		v := argStr(args, f.key)
		if v == "" {
			continue
		}
		if !slices.Contains(f.allowed, v) {
			return "", fmt.Errorf("%s must be one of: %s", f.key, strings.Join(f.allowed, ", "))
		}
		body[f.key] = v
	}
	if len(body) == 0 {
		return "", errors.New("nothing to update: pass status, severity and/or report_state")
	}
	raw, err := api.do(ctx, "PATCH", "/api/exploration/findings/"+id, nil, body)
	if err != nil {
		return "", err
	}
	var f finding
	if err := json.Unmarshal(raw, &f); err != nil {
		return "Updated.", nil
	}
	return fmt.Sprintf("Updated #%s %s: severity %s, status %s, report %s.", f.FindingID, findingTitle(f), f.Severity, f.Status, f.ReportState), nil
}

// ---- rendering ----

func renderFinding(f finding, bindings []trafficBinding, trafficErr error) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# #%s %s\n\n", f.FindingID, findingTitle(f))
	fmt.Fprintf(&b, "- severity: %s\n- status: %s\n- report state: %s\n", f.Severity, f.Status, f.ReportState)
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- class: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- verification: %s (proof-of-exploit level %d)\n", firstNonEmpty(f.VerificationStatus, "unknown"), f.PoELevel)
	if f.TaskID != "" {
		fmt.Fprintf(&b, "- task: %s %s\n", f.TaskID, oneLine(f.TaskDescription, 120))
	}
	if f.TS != "" {
		fmt.Fprintf(&b, "- recorded: %s\n", f.TS)
	}
	if len(f.Assets) > 0 {
		b.WriteString("- assets:\n")
		for _, a := range f.Assets {
			fmt.Fprintf(&b, "  - %s: %s\n", a.Type, a.Label)
		}
	}
	section := func(title, body string) {
		if strings.TrimSpace(body) != "" {
			fmt.Fprintf(&b, "\n## %s\n\n%s\n", title, strings.TrimSpace(body))
		}
	}
	section("Summary", f.Summary)
	section("Evidence", f.Evidence)
	section("Verification note", f.VerificationNote)
	section("Confidence rationale", f.ConfidenceRationale)
	section("Counterevidence", f.Counterevidence)
	if f.ReportStale {
		section("Report", "_Note: evidence changed after this report was written._\n\n"+f.Report)
	} else {
		section("Report", f.Report)
	}
	switch {
	case len(bindings) > 0:
		fmt.Fprintf(&b, "\n## HTTP evidence (%d exchange(s); read with get_finding_traffic)\n\n", len(bindings))
		for _, tb := range bindings {
			s := tb.Snapshot
			fmt.Fprintf(&b, "- binding_id %s: %s %s → %d", tb.ID, s.Method, s.URL, s.Status)
			if tb.Role != "" {
				fmt.Fprintf(&b, " (%s)", tb.Role)
			}
			fmt.Fprintf(&b, ", request %d B, response %d B %s", s.ReqLen, s.RespLen, s.ContentType)
			if tb.Note != "" {
				fmt.Fprintf(&b, " — %s", oneLine(tb.Note, 200))
			}
			b.WriteString("\n")
		}
	case trafficErr != nil && f.TrafficCount > 0:
		fmt.Fprintf(&b, "\n%d HTTP exchange(s) are bound as evidence, but listing them failed: %v\n", f.TrafficCount, trafficErr)
	}
	return truncate(b.String())
}

func findingTitle(f finding) string {
	return firstNonEmpty(f.Name, f.VulnClass, "(unnamed)")
}

func assetLabels(as []findingAsset, n int) string {
	var parts []string
	for i, a := range as {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(as)-n))
			break
		}
		parts = append(parts, a.Label)
	}
	return strings.Join(parts, ", ")
}

func severityCounts(m map[string]any) string {
	var parts []string
	for _, k := range severities {
		if v, ok := m[k].(float64); ok && v > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, int(v)))
		}
	}
	return strings.Join(parts, ", ")
}

// ---- argument helpers ----

func findingFilterQuery(args map[string]any) (url.Values, error) {
	q := url.Values{}
	for _, e := range []struct {
		key     string
		allowed []string
	}{{"severity", severities}, {"status", statuses}, {"report_state", reportStates}} {
		if v := argStr(args, e.key); v != "" {
			if !slices.Contains(e.allowed, v) {
				return nil, fmt.Errorf("%s must be one of: %s", e.key, strings.Join(e.allowed, ", "))
			}
			q.Set(e.key, v)
		}
	}
	setStr(q, args, "verification_status", "verification_status")
	setStr(q, args, "vulnclass", "vulnclass")
	setStr(q, args, "task_id", "task_id")
	setStr(q, args, "q", "q")
	setStr(q, args, "company", "company")
	return q, nil
}

func requireID(args map[string]any) (string, error) {
	id := argStr(args, "id")
	if n, err := strconv.ParseInt(id, 10, 64); err != nil || n <= 0 {
		return "", errors.New("id must be a positive finding_id from list_findings")
	}
	return id, nil
}

// argStr accepts strings and numbers (assistants often send ids as numbers).
func argStr(args map[string]any, k string) string {
	switch v := args[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func argInt(args map[string]any, k string, def int) int {
	switch v := args[k].(type) {
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func argBool(args map[string]any, k string) bool {
	switch v := args[k].(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	}
	return false
}

func argStrings(args map[string]any, k string) []string {
	var out []string
	switch v := args[k].(type) {
	case []any:
		for _, e := range v {
			if s := argStr(map[string]any{"x": e}, "x"); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func setStr(q url.Values, args map[string]any, argKey, queryKey string) {
	if v := argStr(args, argKey); v != "" {
		q.Set(queryKey, v)
	}
}

func clampInt(v, lo, hi int) int { return min(max(v, lo), hi) }

// ---- text helpers ----

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func oneLine(s string, n int) string {
	return clip(strings.Join(strings.Fields(s), " "), n)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func truncate(s string) string {
	if len(s) <= maxToolText {
		return s
	}
	cut := maxToolText
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n\n[truncated: %d of %d bytes shown; narrow the filters or export fewer findings]", cut, len(s))
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func prettyJSON(raw []byte) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return truncate(string(raw))
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return truncate(string(b))
}

// ---- schema helpers ----

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func enumProp(desc string, vals []string) map[string]any {
	return map[string]any{"type": "string", "enum": vals, "description": desc}
}

func cloneProps(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
