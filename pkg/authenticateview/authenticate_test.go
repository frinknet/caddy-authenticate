package authenticateview

import (
	"strings"
	"testing"
)

func baseView() View {
	return View{
		BasePath:    "/auth",
		CallbackURL: "https://example.com/auth/callback",
		ReturnTo:    "/dashboard",
		Providers: []Provider{
			{Name: "google", Label: "Google", ClientID: "gid", CallbackURL: "https://example.com/auth/callback?provider=google&return_to=%2Fdashboard", IsGoogleGIS: true},
			{Name: "github", Label: "Github"},
		},
	}
}

func TestRenderContainsProviderButtons(t *testing.T) {
	html, err := Render(baseView(), "")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(html)
	if !strings.Contains(s, "/auth/login?provider=github") {
		t.Error("missing github button")
	}
	if !strings.Contains(s, "data-client_id=\"gid\"") {
		t.Error("missing GIS client id")
	}
	if !strings.Contains(s, "data-login_uri=\"https://example.com/auth/callback?provider=google&amp;return_to=%2Fdashboard\"") {
		t.Error("missing GIS provider callback URL")
	}
	if !strings.Contains(s, "Continue with Github") {
		t.Error("missing github label")
	}
}

func TestRenderEmailForm(t *testing.T) {
	v := baseView()
	v.EmailEnabled = true
	html, _ := Render(v, "")
	if !strings.Contains(string(html), "/auth/magic/start") {
		t.Error("missing magic form action")
	}
}

func TestRenderInlineCSS(t *testing.T) {
	html, _ := Render(baseView(), ".caddy-auth-btn{color:red}")
	if !strings.Contains(string(html), ".caddy-auth-btn{color:red}") {
		t.Error("inline css not injected")
	}
}

func TestRenderSanitizesReturnTo(t *testing.T) {
	v := baseView()
	v.ReturnTo = "//evil.com"
	html, _ := Render(v, "")
	if strings.Contains(string(html), "return_to=//evil.com") {
		t.Error("return_to not sanitized")
	}
}
