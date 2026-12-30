package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
)

func TestUpdateRequiresWorkingReload(t *testing.T) {
	for _, tc := range []struct {
		reload  func(context.Context) error
		success bool
	}{
		{nil, false},
		{func(context.Context) error { return errors.New("reload failed") }, false},
		{func(context.Context) error { return nil }, true},
	} {
		s := new(Server).WithDefinitionReload(tc.reload)
		w := httptest.NewRecorder()
		s.handleUpdate(w, httptest.NewRequest("POST", "/update", nil))
		var result UpdateResponse
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Success != tc.success || (w.Code == 200) != tc.success {
			t.Fatalf("status %d body %s", w.Code, w.Body)
		}
	}
}
