package auth

import (
	"net/url"
	"testing"
)

func TestSAMLCallbackAddressUsesFortiGateFixedPort(t *testing.T) {
	if got, want := samlCallbackAddress, "127.0.0.1:8020"; got != want {
		t.Fatalf("SAML callback address = %q, want %q", got, want)
	}
}

func TestSAMLStartURLLoginHint(t *testing.T) {
	for _, tc := range []struct {
		name string
		hint string
		want string
	}{
		{name: "no username"},
		{name: "blank username", hint: " "},
		{name: "configured username", hint: " alice+vpn@example.test ", want: "alice+vpn@example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := SAMLAuthenticator{Realm: "staff & contractors", LoginHint: tc.hint}
			u, err := url.Parse(a.startURL("vpn.example.test:10443", 8020))
			if err != nil {
				t.Fatal(err)
			}
			query := u.Query()
			if u.Scheme != "https" || u.Host != "vpn.example.test:10443" || u.Path != "/remote/saml/start" ||
				query.Get("redirect") != "1" || query.Get("local_port") != "8020" || query.Get("realm") != a.Realm {
				t.Fatalf("unexpected SAML start URL %q", u)
			}
			if query.Has("login_hint") != (tc.want != "") || query.Get("login_hint") != tc.want {
				t.Fatalf("login_hint = %q, want %q", query["login_hint"], tc.want)
			}
		})
	}
}
