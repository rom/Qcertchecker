package web

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/certcache"
)

func TestStaticAndVersion(t *testing.T) {
	ts := httptest.NewServer(NewServer().Handler())
	defer ts.Close()
	for _, p := range []string{"/", "/app.js", "/style.css", "/api/version"} {
		resp, err := http.Get(ts.URL + p)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", p, err, resp.StatusCode)
		}
		resp.Body.Close()
	}
	resp, _ := http.Get(ts.URL + "/api/nope")
	if resp.StatusCode != 404 {
		t.Fatal("unknown api should 404")
	}
}

func TestAuth(t *testing.T) {
	s := NewServer()
	s.SetAuth("u", "p")
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	resp, _ := http.Get(ts.URL + "/")
	if resp.StatusCode != 401 {
		t.Fatal("expected 401")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.SetBasicAuth("u", "p")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatal("expected 200 with auth")
	}
}

func TestFilesUploadAndDownload(t *testing.T) {
	ts := httptest.NewServer(NewServer().Handler())
	defer ts.Close()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("files", "key.pub")
	fw.Write([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@host\n"))
	mw.WriteField("pem", "not a key")
	mw.Close()
	resp, err := http.Post(ts.URL+"/api/files", mw.FormDataContentType(), &body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("upload: %v %d", err, resp.StatusCode)
	}
	var out struct {
		ID     string
		Result struct {
			Files []struct {
				Name   string
				Items  []map[string]any
				Errors []string
			}
		}
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if len(out.Result.Files) != 2 || len(out.Result.Files[0].Items) != 1 || len(out.Result.Files[1].Errors) == 0 {
		t.Fatalf("unexpected %+v", out)
	}
	for _, f := range []string{"json", "html", "pdf", "csv", "md", "txt"} {
		r, _ := http.Get(ts.URL + "/api/download?id=" + out.ID + "&format=" + f)
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != 200 || len(b) == 0 {
			t.Fatalf("download %s: %d", f, r.StatusCode)
		}
	}
	r, _ := http.Get(ts.URL + "/api/history")
	var hist []map[string]any
	json.NewDecoder(r.Body).Decode(&hist)
	if len(hist) != 1 || hist[0]["kind"] != "files" {
		t.Fatalf("history %+v", hist)
	}
}

func TestScanJob(t *testing.T) {
	tsrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tsrv.TLS = &tls.Config{}
	tsrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	tsrv.StartTLS()
	defer tsrv.Close()
	ts := httptest.NewServer(NewServer().Handler())
	defer ts.Close()
	body := `{"targets":"` + tsrv.Listener.Addr().String() + `","mode":"quick","timeoutSec":3}`
	resp, err := http.Post(ts.URL+"/api/scan", "application/json", strings.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("scan: %v %d", err, resp.StatusCode)
	}
	var started struct{ ID string }
	json.NewDecoder(resp.Body).Decode(&started)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		r, _ := http.Get(ts.URL + "/api/jobs/" + started.ID)
		var j jobView
		json.NewDecoder(r.Body).Decode(&j)
		r.Body.Close()
		if j.Status != "running" {
			if j.Status != "done" || j.Result == nil || len(j.Result.Services) != 1 || j.Result.Services[0].TLS == nil {
				t.Fatalf("job ended %s: %+v", j.Status, j)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("scan did not finish")
}

func TestBadScan(t *testing.T) {
	ts := httptest.NewServer(NewServer().Handler())
	defer ts.Close()
	resp, _ := http.Post(ts.URL+"/api/scan", "application/json", strings.NewReader(`{"targets":""}`))
	if resp.StatusCode != 400 {
		t.Fatal("expected 400")
	}
}

func TestCacheEndpoints(t *testing.T) {
	s := NewServer()
	c, err := certcache.Open(filepath.Join(t.TempDir(), "c.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.Cache = c
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	upload := func() map[string]any {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		mw.WriteField("pem", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@host\n")
		mw.Close()
		resp, err := http.Post(ts.URL+"/api/files", mw.FormDataContentType(), &body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("upload: %v", err)
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	status := func(out map[string]any) string {
		files := out["result"].(map[string]any)["files"].([]any)
		item := files[0].(map[string]any)["items"].([]any)[0].(map[string]any)
		return item["change"].(map[string]any)["status"].(string)
	}
	if st := status(upload()); st != "new" {
		t.Fatalf("first: %s", st)
	}
	if st := status(upload()); st != "unchanged" {
		t.Fatalf("second: %s", st)
	}
	var list struct {
		Enabled bool
		Entries []map[string]any
	}
	r, _ := http.Get(ts.URL + "/api/cache")
	json.NewDecoder(r.Body).Decode(&list)
	if !list.Enabled || len(list.Entries) != 1 {
		t.Fatalf("list: %+v", list)
	}
	post := func(action, pattern string) map[string]any {
		resp, err := http.Post(ts.URL+"/api/cache/"+action, "application/json", strings.NewReader(`{"pattern":"`+pattern+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	if out := post("exclude", "pasted*"); out["dropped"].(float64) != 1 {
		t.Fatalf("exclude: %+v", out)
	}
	if st := status(upload()); st != "excluded" {
		t.Fatalf("after exclude: %s", st)
	}
	post("unexclude", "pasted*")
	upload()
	if out := post("drop", "file:*"); out["dropped"].(float64) != 1 {
		t.Fatalf("drop: %+v", out)
	}
	if out := post("bogus", ""); out["error"] == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestDownloadSwedish(t *testing.T) {
	ts := httptest.NewServer(NewServer().Handler())
	defer ts.Close()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("pem", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@host\n")
	mw.WriteField("lang", "sv")
	mw.Close()
	resp, _ := http.Post(ts.URL+"/api/files", mw.FormDataContentType(), &body)
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "Kvantsårbar nyckel") {
		t.Fatalf("files result not localised: %s", b)
	}
	var out struct{ ID string }
	json.Unmarshal(b, &out)
	r, _ := http.Get(ts.URL + "/api/download?id=" + out.ID + "&format=txt&lang=sv")
	txt, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(txt), "Publik nyckel") {
		t.Fatalf("download not Swedish: %s", txt)
	}
	r, _ = http.Get(ts.URL + "/api/jobs/" + out.ID + "?lang=en")
	j, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(j), "Quantum-vulnerable key") {
		t.Fatal("?lang=en should return English titles")
	}
}

func TestEndpointLimit(t *testing.T) {
	s := NewServer()
	s.MaxTargets = 10
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	post := func(body string) (int, string) {
		resp, err := http.Post(ts.URL+"/api/scan", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, body := post(`{"targets":"192.0.2.0/30","ports":"443,8443,993","lang":"sv"}`)
	if code != 400 || !strings.Contains(body, "12 slutpunkter (4 värdar × 3 portar)") || !strings.Contains(body, "--max-endpoints 1000") {
		t.Fatalf("%d %s", code, body)
	}
	code, body = post(`{"targets":"192.0.2.0/30","ports":"443,8443,993"}`)
	if code != 400 || !strings.Contains(body, "12 endpoints (4 hosts × 3 ports), above the server limit of 10") {
		t.Fatalf("%d %s", code, body)
	}
	s.MaxTargets = 0 // no limit
	if code, body = post(`{"targets":"192.0.2.0/30","ports":"443,8443,993","timeoutSec":1}`); code != 202 {
		t.Fatalf("unlimited: %d %s", code, body)
	}
}
