// Package web provides the browser GUI: a single-page frontend plus a JSON
// API that drives the same scanner and file analyser the CLI uses.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rom/qcertchecker/internal/certcache"
	"github.com/rom/qcertchecker/internal/certfile"
	"github.com/rom/qcertchecker/internal/certinfo"
	"github.com/rom/qcertchecker/internal/i18n"
	"github.com/rom/qcertchecker/internal/model"
	"github.com/rom/qcertchecker/internal/report"
	"github.com/rom/qcertchecker/internal/scanner"
	"github.com/rom/qcertchecker/internal/version"
	"github.com/rom/qcertchecker/internal/wgscan"
)

//go:embed assets
var assets embed.FS

const (
	maxUploadBytes = 32 << 20
	maxLogLines    = 2000
)

// job is a scan or file analysis retained in memory.
type job struct {
	mu      sync.Mutex
	ID      string
	Kind    string // "scan" | "files"
	At      time.Time
	Status  string // running | done | error | cancelled
	Done    int
	Total   int
	Log     []string
	Err     string
	Result  *model.ScanResult
	cancel  context.CancelFunc
	summary string
	lang    string
}

type jobView struct {
	ID     string            `json:"id"`
	Kind   string            `json:"kind"`
	At     time.Time         `json:"at"`
	Status string            `json:"status"`
	Done   int               `json:"done"`
	Total  int               `json:"total"`
	Log    []string          `json:"log,omitempty"`
	Error  string            `json:"error,omitempty"`
	Result *model.ScanResult `json:"result,omitempty"`
}

// Server hosts the GUI and API.
type Server struct {
	// MaxTargets caps the number of endpoints one GUI scan may expand to.
	MaxTargets int
	// HistoryMax caps retained jobs.
	HistoryMax int
	// ScanConfig is applied to every scan (tests inject a dialer).
	ScanConfig scanner.Config
	// Cache, when set, records every certificate seen and reports changes.
	Cache *certcache.Store

	authUser, authPass string

	mu   sync.Mutex
	seq  int
	jobs []*job // newest first
}

// NewServer creates a server with sensible limits.
func NewServer() *Server {
	return &Server{MaxTargets: 1024, HistoryMax: 50}
}

// SetAuth enables HTTP Basic authentication.
func (s *Server) SetAuth(user, pass string) { s.authUser, s.authPass = user, pass }

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(assets, "assets")
	mux.HandleFunc("POST /api/scan", s.handleScan)
	mux.HandleFunc("GET /api/jobs/{id}", s.handleJob)
	mux.HandleFunc("POST /api/jobs/{id}/cancel", s.handleCancel)
	mux.HandleFunc("POST /api/files", s.handleFiles)
	mux.HandleFunc("GET /api/history", s.handleHistory)
	mux.HandleFunc("GET /api/download", s.handleDownload)
	mux.HandleFunc("GET /api/cache", s.handleCacheList)
	mux.HandleFunc("GET /api/cache/pem", s.handleCachePEM)
	mux.HandleFunc("POST /api/cache/{action}", s.handleCacheAction)
	mux.HandleFunc("GET /api/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"version": version.String()})
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown API endpoint or method: " + r.Method + " " + r.URL.Path})
	})
	mux.Handle("/", http.FileServer(http.FS(sub)))
	return s.security(s.auth(mux))
}

func (s *Server) security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) auth(next http.Handler) http.Handler {
	if s.authUser == "" && s.authPass == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(s.authUser)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(s.authPass)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="qcertchecker"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, format string, a ...any) {
	writeJSON(w, code, map[string]string{"error": fmt.Sprintf(format, a...)})
}

func (s *Server) newJob(kind string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	prefix := "s"
	if kind == "files" {
		prefix = "f"
	}
	j := &job{ID: prefix + strconv.Itoa(s.seq), Kind: kind, At: time.Now().UTC(), Status: "running"}
	s.jobs = append([]*job{j}, s.jobs...)
	// Evict the oldest finished jobs beyond the cap.
	for len(s.jobs) > s.HistoryMax {
		idx := -1
		for i := len(s.jobs) - 1; i >= 0; i-- {
			if s.jobs[i].status() != "running" {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		s.jobs = append(s.jobs[:idx], s.jobs[idx+1:]...)
	}
	return j
}

func (j *job) status() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.Status
}

func (s *Server) find(id string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

type scanRequest struct {
	Targets         string   `json:"targets"`
	Ports           string   `json:"ports"`
	Protocol        string   `json:"protocol"`
	StartTLS        string   `json:"starttls"`
	SNI             string   `json:"sni"`
	Mode            string   `json:"mode"`
	TimeoutSec      int      `json:"timeoutSec"`
	Concurrency     int      `json:"concurrency"`
	ExpiryWarnDays  int      `json:"expiryWarnDays"`
	ExpiryCritDays  int      `json:"expiryCritDays"`
	Safe            bool     `json:"safe"`
	NoCache         bool     `json:"noCache"`
	Disable         []string `json:"disable"`
	Resolver        string   `json:"resolver"`
	Lang            string   `json:"lang"`
	KrbRealm        string   `json:"krbRealm"`
	KrbUser         string   `json:"krbUser"`
	NoAIA           bool     `json:"noAia"`
	SNMPCommunities []string `json:"snmpCommunities"`
	// WGConfig is a wg-quick client configuration (contains a private key;
	// it is used for this scan only and never stored or returned).
	WGConfig string `json:"wgConfig"`
	QUIC     bool   `json:"quic"`
	// CrtshDays > 0 searches crt.sh for recent issuance (sends domain names to crt.sh).
	CrtshDays int `json:"crtshDays"`
}

// MaxConcurrency caps the parallel workers a GUI user may request.
const MaxConcurrency = 256

func expiryLimits(warn, crit int) (int, int, error) {
	if warn < 0 || crit < 0 || warn > 3650 || crit > 3650 {
		return 0, 0, fmt.Errorf("expiry limits must be between 0 and 3650 days")
	}
	if warn > 0 && crit > warn {
		return 0, 0, fmt.Errorf("expiry hard limit (%d) must not exceed the soft limit (%d)", crit, warn)
	}
	return warn, crit, nil
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}
	cfg := s.ScanConfig
	cfg.Targets = []string{req.Targets}
	cfg.Ports = req.Ports
	cfg.Protocol = req.Protocol
	cfg.StartTLS = req.StartTLS
	cfg.SNI = strings.TrimSpace(req.SNI)
	cfg.Quick = req.Mode == "quick"
	if req.TimeoutSec > 0 && req.TimeoutSec <= 120 {
		cfg.Timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	cfg.Safe = req.Safe
	for _, d := range req.Disable {
		ok := false
		for _, c := range scanner.Checks {
			if c == d {
				ok = true
			}
		}
		if !ok {
			errJSON(w, http.StatusBadRequest, "unknown check %q", d)
			return
		}
	}
	cfg.Disable = append(append([]string(nil), s.ScanConfig.Disable...), req.Disable...)
	if req.KrbRealm != "" {
		cfg.KrbRealm = strings.TrimSpace(req.KrbRealm)
	}
	if req.KrbUser != "" {
		cfg.KrbUser = strings.TrimSpace(req.KrbUser)
	}
	cfg.NoAIA = cfg.NoAIA || req.NoAIA
	if strings.TrimSpace(req.WGConfig) != "" {
		wc, err := wgscan.ParseConfig(req.WGConfig)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "%v", err)
			return
		}
		cfg.WireGuard = wc
	}
	cfg.QUIC = cfg.QUIC || req.QUIC
	if req.CrtshDays > 0 {
		if req.CrtshDays > 3650 {
			errJSON(w, http.StatusBadRequest, "crtshDays must be at most 3650")
			return
		}
		cfg.CrtshDays = req.CrtshDays
	}
	if len(req.SNMPCommunities) > 0 {
		if len(req.SNMPCommunities) > 20 {
			errJSON(w, http.StatusBadRequest, "at most 20 SNMP communities")
			return
		}
		cfg.SNMPCommunities = req.SNMPCommunities
	}
	if req.Resolver != "" {
		cfg.Resolver = strings.TrimSpace(req.Resolver)
	}
	if req.Concurrency != 0 {
		if req.Concurrency < 1 || req.Concurrency > MaxConcurrency {
			errJSON(w, http.StatusBadRequest, "concurrency must be between 1 and %d", MaxConcurrency)
			return
		}
		cfg.Concurrency = req.Concurrency
	}
	var err error
	if cfg.ExpiryWarnDays, cfg.ExpiryCritDays, err = expiryLimits(req.ExpiryWarnDays, req.ExpiryCritDays); err != nil {
		errJSON(w, http.StatusBadRequest, "%v", err)
		return
	}
	switch cfg.Protocol {
	case "", "auto", "tls", "ssh":
	default:
		errJSON(w, http.StatusBadRequest, "protocol must be auto, tls or ssh")
		return
	}
	cfg.MaxHosts = s.MaxTargets // 0 = target package default (65536 per spec)
	jobs, err := scanner.Plan(cfg)
	if err != nil {
		errJSON(w, http.StatusBadRequest, "%v", err)
		return
	}
	if s.MaxTargets > 0 && len(jobs) > s.MaxTargets {
		msg := fmt.Sprintf("scan expands to %d endpoints (%s), above the server limit of %d. Use fewer ports (e.g. 'common' instead of 'all') or a smaller range, or start the server with --max-endpoints %d (0 = no limit).",
			len(jobs), describeJobs(jobs), s.MaxTargets, roundUp(len(jobs)))
		errJSON(w, http.StatusBadRequest, "%s", i18n.Title(req.Lang, msg))
		return
	}
	j := s.newJob("scan")
	j.lang = i18n.Normalize(req.Lang)
	j.Total = len(jobs)
	j.summary = summarizeTargets(req.Targets)
	ctx, cancel := context.WithCancel(context.Background())
	j.cancel = cancel
	partial := &model.ScanResult{Tool: version.Name, Version: version.Version, Started: time.Now().UTC(), Targets: cfg.Targets}
	j.Result = partial
	go func() {
		defer cancel()
		res, err := scanner.Run(ctx, cfg, scanner.Progress{
			OnLog: func(l string) {
				j.mu.Lock()
				if len(j.Log) < maxLogLines {
					j.Log = append(j.Log, time.Now().Format("15:04:05")+" "+l)
				}
				j.mu.Unlock()
			},
			OnDone: func(sr model.ServiceResult) {
				j.mu.Lock()
				j.Done++
				cp := *j.Result
				cp.Services = append(append([]model.ServiceResult(nil), cp.Services...), sr)
				cp.Finalize()
				j.Result = &cp
				j.mu.Unlock()
			},
		})
		if res != nil && s.Cache != nil && !req.NoCache && ctx.Err() == nil {
			s.Cache.Apply(res, time.Now())
			res.Finalize()
			if err := s.Cache.Save(); err != nil {
				j.mu.Lock()
				j.Log = append(j.Log, "certificate cache: "+err.Error())
				j.mu.Unlock()
			}
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		if res != nil {
			j.Result = res
		}
		switch {
		case ctx.Err() != nil:
			j.Status = "cancelled"
		case err != nil:
			j.Status, j.Err = "error", err.Error()
		default:
			j.Status = "done"
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"id": j.ID})
}

func summarizeTargets(t string) string {
	f := strings.Fields(strings.ReplaceAll(t, ",", " "))
	if len(f) == 0 {
		return ""
	}
	if len(f) > 3 {
		return strings.Join(f[:3], ", ") + fmt.Sprintf(" +%d more", len(f)-3)
	}
	return strings.Join(f, ", ")
}

func (j *job) view(withLog bool, lang string) jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	if lang == "" {
		lang = j.lang
	}
	v := jobView{ID: j.ID, Kind: j.Kind, At: j.At, Status: j.Status, Done: j.Done, Total: j.Total, Error: j.Err, Result: report.Localize(j.Result, lang)}
	if withLog {
		v.Log = append([]string(nil), j.Log...)
	}
	return v
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	j := s.find(r.PathValue("id"))
	if j == nil {
		errJSON(w, http.StatusNotFound, "no such job")
		return
	}
	writeJSON(w, http.StatusOK, j.view(true, r.URL.Query().Get("lang")))
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	j := s.find(r.PathValue("id"))
	if j == nil {
		errJSON(w, http.StatusNotFound, "no such job")
		return
	}
	if j.cancel != nil {
		j.cancel()
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(maxUploadBytes); err != nil {
		errJSON(w, http.StatusBadRequest, "upload: %v", err)
		return
	}
	res := &model.ScanResult{Tool: version.Name, Version: version.Version, Started: time.Now().UTC()}
	warn, _ := strconv.Atoi(r.FormValue("expiryWarnDays"))
	crit, _ := strconv.Atoi(r.FormValue("expiryCritDays"))
	warn, crit, err := expiryLimits(warn, crit)
	if err != nil {
		errJSON(w, http.StatusBadRequest, "%v", err)
		return
	}
	opts := certinfo.Options{Now: s.ScanConfig.Now, ExpiryWarnDays: warn, ExpiryCritDays: crit,
		FetchAIA: !s.ScanConfig.NoAIA && r.FormValue("noAia") != "true"}
	var names []string
	if r.MultipartForm != nil {
		for _, fh := range r.MultipartForm.File["files"] {
			f, err := fh.Open()
			if err != nil {
				res.Files = append(res.Files, model.FileResult{Name: fh.Filename, Errors: []string{err.Error()}})
				continue
			}
			data, err := io.ReadAll(io.LimitReader(f, certfile.MaxSize+1))
			f.Close()
			if err != nil {
				res.Files = append(res.Files, model.FileResult{Name: fh.Filename, Errors: []string{err.Error()}})
				continue
			}
			res.Files = append(res.Files, certfile.Analyze(fh.Filename, data, opts))
			names = append(names, fh.Filename)
		}
	}
	if p := r.FormValue("pem"); strings.TrimSpace(p) != "" {
		res.Files = append(res.Files, certfile.Analyze("pasted text", []byte(p), opts))
		names = append(names, "pasted text")
	}
	if len(res.Files) == 0 {
		errJSON(w, http.StatusBadRequest, "no files uploaded and no text pasted")
		return
	}
	res.Finished = time.Now().UTC()
	if s.Cache != nil && r.FormValue("noCache") != "true" {
		s.Cache.Apply(res, time.Now())
		s.Cache.Save()
	}
	res.Finalize()
	j := s.newJob("files")
	lang := i18n.Normalize(r.FormValue("lang"))
	j.lang = lang
	j.mu.Lock()
	j.Status, j.Result, j.Total, j.Done = "done", res, len(res.Files), len(res.Files)
	j.summary = summarizeTargets(strings.Join(names, ","))
	j.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"id": j.ID, "result": report.Localize(res, lang)})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	list := append([]*job(nil), s.jobs...)
	s.mu.Unlock()
	type item struct {
		ID      string    `json:"id"`
		Kind    string    `json:"kind"`
		At      time.Time `json:"at"`
		Status  string    `json:"status"`
		Summary string    `json:"summary"`
	}
	out := []item{}
	for _, j := range list {
		j.mu.Lock()
		sum := j.summary
		if j.Result != nil {
			grades := map[string]int{}
			for _, sv := range j.Result.Services {
				if sv.Grade != "" {
					grades[sv.Grade]++
				}
			}
			var gs []string
			for g, n := range grades {
				gs = append(gs, fmt.Sprintf("%s×%d", g, n))
			}
			sort.Strings(gs)
			if len(gs) > 0 {
				sum += " — " + strings.Join(gs, " ")
			}
		}
		out = append(out, item{j.ID, j.Kind, j.At, j.Status, sum})
		j.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	j := s.find(r.URL.Query().Get("id"))
	if j == nil {
		errJSON(w, http.StatusNotFound, "no such job")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "txt" {
		format = "text"
	}
	j.mu.Lock()
	res := j.Result
	j.mu.Unlock()
	if res == nil {
		errJSON(w, http.StatusConflict, "job has no result yet")
		return
	}
	ok := false
	for _, f := range report.Formats {
		if f == format {
			ok = true
		}
	}
	if !ok {
		errJSON(w, http.StatusBadRequest, "format must be one of %s", strings.Join(report.Formats, ", "))
		return
	}
	lang := r.URL.Query().Get("lang")
	if lang == "" {
		lang = j.lang
	}
	if lang == "" {
		lang = i18n.FromAcceptLanguage(r.Header.Get("Accept-Language"))
	}
	ct, ext := report.ContentType(format)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="qcertchecker-%s.%s"`, j.ID, ext))
	report.WriteLang(w, res, format, false, lang)
}

type cacheEntryView struct {
	certcache.Entry
	HasPEM bool `json:"hasPem"`
}

func (s *Server) handleCacheList(w http.ResponseWriter, r *http.Request) {
	if s.Cache == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "entries": []any{}, "excludes": []string{}})
		return
	}
	var out []cacheEntryView
	for _, e := range s.Cache.Entries() {
		v := cacheEntryView{Entry: e, HasPEM: e.PEM != ""}
		v.PEM = ""
		out = append(out, v)
	}
	if out == nil {
		out = []cacheEntryView{}
	}
	ex := s.Cache.Excludes()
	if ex == nil {
		ex = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "path": s.Cache.Path(), "entries": out, "excludes": ex})
}

func (s *Server) handleCachePEM(w http.ResponseWriter, r *http.Request) {
	if s.Cache == nil {
		errJSON(w, http.StatusNotFound, "certificate cache disabled")
		return
	}
	key := r.URL.Query().Get("key")
	for _, e := range s.Cache.Entries() {
		if e.Key == key && e.PEM != "" {
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Content-Disposition", `attachment; filename="certificate.pem"`)
			io.WriteString(w, e.PEM)
			return
		}
	}
	errJSON(w, http.StatusNotFound, "no cached PEM for that key")
}

// handleCacheAction implements POST /api/cache/{drop,clear,exclude,unexclude}
// with body {"pattern": "..."}.
func (s *Server) handleCacheAction(w http.ResponseWriter, r *http.Request) {
	if s.Cache == nil {
		errJSON(w, http.StatusNotFound, "certificate cache disabled")
		return
	}
	var req struct {
		Pattern string `json:"pattern"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	req.Pattern = strings.TrimSpace(req.Pattern)
	out := map[string]any{"ok": true}
	switch r.PathValue("action") {
	case "drop":
		if req.Pattern == "" {
			errJSON(w, http.StatusBadRequest, "pattern required")
			return
		}
		out["dropped"] = s.Cache.Drop(req.Pattern)
	case "clear":
		out["dropped"] = s.Cache.Clear()
	case "exclude":
		if req.Pattern == "" {
			errJSON(w, http.StatusBadRequest, "pattern required")
			return
		}
		out["dropped"] = s.Cache.AddExclude(req.Pattern)
	case "unexclude":
		out["ok"] = s.Cache.RemoveExclude(req.Pattern)
	default:
		errJSON(w, http.StatusNotFound, "unknown cache action")
		return
	}
	if err := s.Cache.Save(); err != nil {
		errJSON(w, http.StatusInternalServerError, "saving cache: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// describeJobs summarises a job list as "N hosts × M ports".
func describeJobs(jobs []scanner.Job) string {
	hosts, ports := map[string]bool{}, map[int]bool{}
	for _, j := range jobs {
		hosts[j.Host], ports[j.Port] = true, true
	}
	return fmt.Sprintf("%d hosts × %d ports", len(hosts), len(ports))
}

func roundUp(n int) int {
	step := 1000
	return (n + step - 1) / step * step
}
