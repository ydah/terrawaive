package terrawaive

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
)

func RenderDashboard(report Report) string {
	status := "PASSED"
	if report.Summary.ViolationsBlock > 0 {
		status = "BLOCKED"
	}
	rows := ""
	for _, violation := range report.Violations {
		rows += fmt.Sprintf("<tr><td>%s</td><td>%s:%d</td><td>%s</td></tr>",
			html.EscapeString(violation.Type), html.EscapeString(violation.FilePath), violation.Line, html.EscapeString(violation.Severity))
	}
	if rows == "" {
		rows = `<tr><td colspan="3">No policy violations found.</td></tr>`
	}
	return fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"><title>TerraWaive</title>
<style>body{font-family:system-ui;margin:0;background:#f7f8fa;color:#1d2530}header{background:#fff;border-bottom:1px solid #d9dee7;padding:16px 24px;display:flex;justify-content:space-between}main{max-width:1100px;margin:0 auto;padding:24px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.metric{background:#fff;border:1px solid #d9dee7;border-radius:8px;padding:14px}table{width:100%%;border-collapse:collapse;background:#fff;margin-top:24px}td,th{padding:10px;border-bottom:1px solid #d9dee7;text-align:left}</style></head>
<body><header><strong>TerraWaive</strong><strong>%s</strong></header><main><section class="grid">
<div class="metric">Exceptions<br><strong>%d</strong></div><div class="metric">Blocking<br><strong>%d</strong></div><div class="metric">Warnings<br><strong>%d</strong></div>
</section><table><thead><tr><th>Type</th><th>Location</th><th>Severity</th></tr></thead><tbody>%s</tbody></table></main></body></html>`,
		status, report.Summary.ExceptionsTotal, report.Summary.ViolationsBlock, report.Summary.ViolationsWarning, rows)
}

func StartServer(report Report, host string, port string) error {
	if host == "" {
		host = "127.0.0.1"
	}
	if port == "" {
		port = "3000"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("content-type", "text/html; charset=utf-8")
		_, _ = writer.Write([]byte(RenderDashboard(report)))
	})
	mux.HandleFunc("/api/v1/scans", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("content-type", "application/json; charset=utf-8")
		if request.Method == http.MethodPost {
			writer.WriteHeader(http.StatusCreated)
			_, _ = writer.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(writer, request)
	})
	mux.HandleFunc("/api/v1/repositories/", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("content-type", "application/json; charset=utf-8")
		if hasSuffix(request.URL.Path, "/exceptions") {
			_ = json.NewEncoder(writer).Encode(report.Exceptions)
			return
		}
		if hasSuffix(request.URL.Path, "/violations") {
			_ = json.NewEncoder(writer).Encode(report.Violations)
			return
		}
		if hasSuffix(request.URL.Path, "/trends") {
			_ = json.NewEncoder(writer).Encode([]Summary{report.Summary})
			return
		}
		http.NotFound(writer, request)
	})
	fmt.Printf("TerraWaive dashboard: http://%s:%s\n", host, port)
	return http.ListenAndServe(host+":"+port, mux)
}

func hasSuffix(value, suffix string) bool {
	return len(value) >= len(suffix) && value[len(value)-len(suffix):] == suffix
}
