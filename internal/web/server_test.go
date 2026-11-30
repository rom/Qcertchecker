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
	"strings"
	"testing"
	"time"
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
