package ocm

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type nfWarning struct {
	log.ContextLogger
	text string
}

func (w *nfWarning) Warn(args ...any) { w.text += fmt.Sprint(args...) }

func TestNFS64RejectedKey(t *testing.T) {
	logger := &nfWarning{ContextLogger: log.NewNOPFactory().Logger()}
	s := &Service{credentials: new(oauthCredentials), logger: logger, users: []option.OCMUser{{Name: "fixture", Token: "configured-marker"}}, userManager: new(UserManager)}
	s.userManager.UpdateUsers(s.users)
	req := httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	req.Header.Set("Authorization", "Bearer rejected-marker")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || !strings.Contains(logger.text, "authentication failed") {
		t.Fatal("missing rejection or warning", w.Code)
	}
	for _, marker := range []string{"rejected-marker", "configured-marker"} {
		if strings.Contains(logger.text, marker) || strings.Contains(w.Body.String(), marker) {
			t.Error("credential appeared in log or response")
		}
	}
}
