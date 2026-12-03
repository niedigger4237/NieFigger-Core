package clashapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/sagernet/sing-box/common/chainstats"
	"encoding/json"
)

func TestNFPatch0023ChainStatsAuthentication(t *testing.T) {
	reg := chainstats.NewRegistry()
	reg.Register("edge")
	for _, tc := range []struct{
		name,secret,auth string
		registry *chainstats.Registry
		status int
	}{
		{"disabled","","",reg,404},
		{"no-registry","secret","Bearer secret",nil,404},
		{"unauthenticated","secret","",reg,401},
		{"wrong-secret","secret","Bearer wrong",reg,401},
		{"authenticated","secret","Bearer secret",reg,200},
	}{
		t.Run(tc.name,func(t *testing.T){
			router := chi.NewRouter()
			router.Group(func(r chi.Router){
				r.Use(authentication(tc.secret))
				registerNFChainStats(r,tc.secret,tc.registry)
			})
			req := httptest.NewRequest(http.MethodGet,"/nf/chain-stats",nil)
			req.Header.Set("Authorization",tc.auth)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec,req)
			if rec.Code != tc.status { t.Fatalf("status=%d want=%d",rec.Code,tc.status) }
			if tc.status == 200 {
				var response struct {
					Version int `json:"version"`
					Counters map[string]chainstats.Bytes `json:"counters"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(),&response); err != nil { t.Fatal(err) }
				if _,ok := response.Counters["edge"]; response.Version != 1 || !ok { t.Fatal(response) }
			}
		})
	}
}
