package github

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// exchange is one expected request and GitHub's answer to it.
type exchange struct {
	method, uri string // path and query
	sent        string // the JSON body, empty for none
	status      int
	answer      string
}

// scripted checks that exactly these requests are made, in this order.
func scripted(t *testing.T, want ...exchange) *Client {
	t.Helper()
	n := 0
	c, err := NewClientWithTransport("test", transportFunc(func(r *http.Request) (*http.Response, error) {
		if n >= len(want) {
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
		}
		w := want[n]
		n++
		if r.Method != w.method || r.URL.Host != "api.github.com" || r.URL.RequestURI() != w.uri {
			t.Errorf("request %s %s, want %s %s", r.Method, r.URL, w.method, w.uri)
		}
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		if w.sent == "" && len(body) > 0 {
			t.Errorf("sent %s, want no body", body)
		}
		if w.sent != "" {
			var got, wanted any
			if err := json.Unmarshal(body, &got); err != nil {
				t.Errorf("body %q: %v", body, err)
			}
			if err := json.Unmarshal([]byte(w.sent), &wanted); err != nil {
				t.Error(err)
			}
			if !reflect.DeepEqual(got, wanted) {
				t.Errorf("sent %s, want %s", body, w.sent)
			}
		}
		contentType := "application/json"
		if w.status == 200 && strings.HasSuffix(w.uri, "/zip") {
			contentType = "application/zip"
		}
		return &http.Response{StatusCode: w.status, Header: http.Header{"Content-Type": {contentType}},
			Body: io.NopCloser(strings.NewReader(w.answer)), Request: r}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if n != len(want) {
			t.Errorf("%d requests, want %d", n, len(want))
		}
	})
	return c
}

func TestJob(t *testing.T) {
	c := scripted(t, exchange{"GET", "/repos/o/r/actions/jobs/555", "", 200,
		`{"id": 555, "run_id": 100, "run_attempt": 2, "status": "in_progress", "name": "sign (arm64)"}`})
	j, err := c.Job(testRepo, 555)
	if err != nil || j.ID != 555 || j.RunID != 100 || j.RunAttempt != 2 || j.Status != "in_progress" || j.Name != "sign (arm64)" {
		t.Fatalf("%+v %v", j, err)
	}
}

func TestPendingDeployments(t *testing.T) {
	c := scripted(t, exchange{"GET", "/repos/o/r/actions/runs/100/pending_deployments", "", 200,
		`[{"environment": {"id": 7, "name": "release"}, "current_user_can_approve": true},
		  {"environment": {"id": 8, "name": "docs"}, "current_user_can_approve": false}]`})
	got, err := c.PendingDeployments(testRepo, 100)
	want := []PendingDeployment{{7, "release", true}, {8, "docs", false}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestApproveDeployment(t *testing.T) {
	c := scripted(t, exchange{"POST", "/repos/o/r/actions/runs/100/pending_deployments",
		`{"environment_ids": [7], "state": "approved", "comment": "why"}`, 200, `[]`})
	if err := c.ApproveDeployment(testRepo, 100, 7, "why"); err != nil {
		t.Fatal(err)
	}
}

func TestPublishPayload(t *testing.T) {
	data := []byte{0, 0xff, 'x'}
	c := scripted(t,
		exchange{"POST", "/repos/o/r/git/blobs", `{"content": "` + base64.StdEncoding.EncodeToString(data) + `", "encoding": "base64"}`, 201, `{"sha": "abc"}`},
		exchange{"POST", "/repos/o/r/git/refs", `{"ref": "refs/placet/1-1-2", "sha": "abc"}`, 201, `{}`},
		exchange{"POST", "/repos/o/r/git/refs", `{"ref": "refs/placet/1-1-2", "sha": "abc"}`, 422, `{"message": "Reference already exists"}`},
		exchange{"DELETE", "/repos/o/r/git/refs/placet/1-1-2", "", 204, ""},
	)
	sha, err := c.CreateBlob(testRepo, data)
	if err != nil || sha != "abc" {
		t.Fatalf("%q %v", sha, err)
	}
	if err := c.CreateRef(testRepo, "placet/1-1-2", sha); err != nil {
		t.Fatal(err)
	}
	if err := c.CreateRef(testRepo, "placet/1-1-2", sha); !RefExists(err) {
		t.Fatalf("got %v", err)
	}
	if err := c.DeleteRef(testRepo, "placet/1-1-2"); err != nil {
		t.Fatal(err)
	}
}

func TestArtifactFile(t *testing.T) {
	const uri = "/repos/o/r/actions/artifacts/9/zip"
	c := scripted(t,
		exchange{"GET", uri, "", 200, string(zipOf(t, map[string]string{"request.json": "{}"}))},
		exchange{"GET", uri, "", 404, `{"message": "Not Found"}`},
		exchange{"GET", uri, "", 200, strings.Repeat("x", maxDownload+1)},
	)
	if b, err := c.ArtifactFile(testRepo, 9, "request.json"); err != nil || string(b) != "{}" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := c.ArtifactFile(testRepo, 9, "request.json"); !NotFound(err) {
		t.Fatalf("got %v", err)
	}
	if _, err := c.ArtifactFile(testRepo, 9, "request.json"); !errors.Is(err, ErrBadArtifact) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

func TestFileAt(t *testing.T) {
	const uri = "/repos/o/r/contents/.placet/a%20b"
	c := scripted(t,
		exchange{"GET", uri + "?ref=v1%2B2", "", 200, `{"type": "file", "encoding": "base64", "size": 2, "content": "aG\nk="}`},
		exchange{"GET", uri, "", 404, `{"message": "Not Found"}`},
		exchange{"GET", uri, "", 200, `{"type": "dir"}`},
		exchange{"GET", uri, "", 200, `{"type": "file", "encoding": "none", "size": 2000000}`},
	)
	if b, err := c.FileAt(testRepo, ".placet/a b", "v1+2"); err != nil || string(b) != "hi" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := c.FileAt(testRepo, ".placet/a b", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := c.FileAt(testRepo, ".placet/a b", ""); err == nil || !strings.Contains(err.Error(), "not a file") {
		t.Fatalf("got %v", err)
	}
	if _, err := c.FileAt(testRepo, ".placet/a b", ""); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

func TestEnvironmentExists(t *testing.T) {
	const uri = "/repos/o/r/environments/re%20lease"
	c := scripted(t,
		exchange{"GET", uri, "", 200, `{"name": "re lease"}`},
		exchange{"GET", uri, "", 404, `{"message": "Not Found"}`},
		exchange{"GET", uri, "", 403, `{"message": "Forbidden"}`},
	)
	for i, want := range []struct{ ok, fails bool }{{true, false}, {false, false}, {false, true}} {
		ok, err := c.EnvironmentExists(testRepo, "re lease")
		if ok != want.ok || (err != nil) != want.fails {
			t.Errorf("%d: %v %v", i, ok, err)
		}
	}
}
