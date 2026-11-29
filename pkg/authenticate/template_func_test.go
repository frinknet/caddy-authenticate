package authenticate

import (
	"html/template"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTemplateAuthenticateFunction(t *testing.T) {
	oldFallback, oldHosts := fallback, byHost
	defer func() { fallback, byHost = oldFallback, oldHosts }()
	fallback = nil
	byHost = map[string]*Authenticate{}

	fn := AuthenticateFunc{}.CustomTemplateFunctions()["authenticate"].(func(...any) (template.HTML, error))
	if _, err := fn(); err == nil {
		t.Fatal("expected error without configured instance")
	}

	a := testInstance()
	a.Providers["github"] = &ProviderConfig{ClientID: "gh"}
	RegisterInstance("example.com", a)
	r := httptest.NewRequest("GET", "http://example.com/private?return_to=/private", nil)
	out, err := fn(r, ".x{color:red}")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	html := string(out)
	if !strings.Contains(html, "Continue with Github") || !strings.Contains(html, ".x{color:red}") {
		t.Fatalf("unexpected html: %s", html)
	}
}
