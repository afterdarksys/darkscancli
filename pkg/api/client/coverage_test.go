package client

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPartialDirectoryResponse(t *testing.T) {
	body := `{"success":false,"error":"limit","directory":{"submitted":1,"walk_complete":false},"results":[{"FilePath":"a","Infected":true}]}`
	results, d, err := new(Client).parseResponse(&http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader(body))})
	if err == nil || d == nil || d.Submitted != 1 || d.WalkComplete || len(results) != 1 || !results[0].Infected {
		t.Fatalf("%+v %v %v", d, results, err)
	}
}
