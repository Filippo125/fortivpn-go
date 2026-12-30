package ipsec

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestIPsecSAMLPerformsBootstrapAndReturnsCallbackCredentials(t *testing.T) {
	const startURL = "https://idp.example.test/login?SAMLRequest=a%2fb&RelayState=office%20vpn"
	for _, tt := range []struct{ name, hint, wantURL string }{
		{"no hint", "", startURL},
		{"suggest another account", " bob+vpn@example.test ", startURL + "&login_hint=bob%2Bvpn%40example.test"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testIPsecSAMLExchange(t, tt.hint, tt.wantURL)
		})
	}
}

func testIPsecSAMLExchange(t *testing.T, loginHint, wantURL string) {
	t.Helper()
	var callbackURL string
	postedUID := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/saml_login" {
			t.Fatalf("request = %s %s", r.Method, r.URL.String())
		}
		if r.RequestURI != "/saml_login?" {
			t.Fatalf("RequestURI = %q", r.RequestURI)
		}
		if contentType := r.Header.Get("Content-Type"); contentType != "application/x-www-form-urlencoded" {
			t.Fatalf("Content-Type = %q", contentType)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		uid := r.Form.Get("UID")
		if len(uid) != 32 || strings.ToUpper(uid) != uid {
			t.Fatal("invalid bootstrap UID")
		}
		postedUID <- uid
		callback, err := url.Parse(callbackURL)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := r.Form.Get("REDIRECT_PORT"), callback.Port(); got != want {
			t.Fatalf("REDIRECT_PORT = %q, want %q", got, want)
		}
		fmt.Fprint(w, `<html><script language="JavaScript">window.location="https://idp.example.test/login?SAMLRequest=a%2fb&amp;RelayState=office%20vpn";</script></html>`)
	}))
	defer server.Close()
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(serverURL.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	authenticator := &SAMLAuthenticator{
		Gateway:         serverURL.Hostname(),
		Port:            uint16(port),
		LoginHint:       loginHint,
		CallbackAddress: "127.0.0.1:0",
		HTTPClient:      server.Client(),
		OnCallbackListener: func(value string) {
			callbackURL = value
		},
		OpenURL: func(rawURL string) error {
			if rawURL != wantURL {
				t.Fatalf("browser URL = %q, want %q", rawURL, wantURL)
			}
			response, err := http.Get(callbackURL + "?username=alice%40example.test&tokenid=temporary-token&UID=ignored")
			if err != nil {
				return err
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("callback status = %d", response.StatusCode)
			}
			page, err := io.ReadAll(response.Body)
			if err != nil {
				return err
			}
			if !strings.Contains(string(page), "window.close()") || !strings.Contains(string(page), "You can close this tab.") {
				t.Fatal("callback page should request tab closure and provide a manual fallback")
			}
			return nil
		},
	}

	credentials, err := authenticator.Authenticate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := credentials.Username, "alice@example.test"; got != want {
		t.Fatalf("username = %q, want %q", got, want)
	}
	if got, want := string(credentials.Token), "temporary-token"; got != want {
		t.Fatal("callback token mismatch")
	}
	uid := <-postedUID
	if string(credentials.UID) != uid {
		t.Fatal("SAML UID changed between bootstrap and callback")
	}
	o := options()
	o.Username, o.SAMLUID, o.Password = credentials.Username, credentials.UID, credentials.Token
	assertEAPBinding(t, o, uid)
}

func TestIPsecSAMLRejectsInvalidGateway(t *testing.T) {
	authenticator := &SAMLAuthenticator{Gateway: "vpn.example.test/path", Port: 1001}
	if _, err := authenticator.Authenticate(context.Background()); err == nil {
		t.Fatal("accepted invalid gateway")
	}
}

func TestIPsecSAMLRequiresBrowserOpener(t *testing.T) {
	authenticator := &SAMLAuthenticator{
		Gateway:         "vpn.example.test",
		Port:            1001,
		CallbackAddress: "127.0.0.1:0",
	}
	if _, err := authenticator.Authenticate(context.Background()); err == nil {
		t.Fatal("accepted missing browser opener")
	}
}

func TestParseSAMLStartURLRejectsMissingURL(t *testing.T) {
	if _, err := parseSAMLStartURL("<html>missing redirect</html>", ""); err == nil {
		t.Fatal("accepted response without SAML start URL")
	}
}

func TestParseSAMLStartURLPreservesGatewayHint(t *testing.T) {
	const startURL = "https://idp.example.test/login?login_hint=alice%40example.test&SAMLRequest=a%2fb"
	got, err := parseSAMLStartURL(startURL, "bob@example.test")
	if err != nil || got != startURL {
		t.Fatalf("parseSAMLStartURL() = %q, %v; want %q", got, err, startURL)
	}
}

func TestCredentialsFromSAMLCallbackRequiresBothValues(t *testing.T) {
	for _, query := range []url.Values{
		{"username": {"alice"}},
		{"tokenid": {"token"}},
		{"username": {"alice\nadmin"}, "tokenid": {"token"}},
	} {
		if _, err := credentialsFromSAMLCallback(query); err == nil {
			t.Fatalf("accepted query %v", query)
		}
	}
}

func TestCredentialsFromSAMLCallbackDecodesFortiGateUsername(t *testing.T) {
	credentials, err := credentialsFromSAMLCallback(url.Values{
		"username": {"alice%40example.test"},
		"tokenid":  {"token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "alice@example.test" {
		t.Fatalf("username = %q", credentials.Username)
	}
}
