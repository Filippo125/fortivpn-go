package fortinet

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSAMLBrowserURLGatewayHandoff(t *testing.T) {
	const hint = "user+vpn@example.test"
	const start = "https://vpn.example.test/remote/saml/start?redirect=1&login_hint=user%2Bvpn%40example.test"
	const idp = "https://idp.example.test/saml2?SAMLRequest=b%2fb&Signature=X%2bY&RelayState=x%20y"
	for _, tc := range []struct {
		name, target, want string
		js, sameOriginHop  bool
	}{
		{"redirect", idp + "#section", idp + "&login_hint=user%2Bvpn%40example.test#section", false, false},
		{"gateway then JavaScript", idp, idp + "&login_hint=user%2Bvpn%40example.test", true, true},
		{"gateway supplies hint", idp + "&login_hint=other", idp + "&login_hint=other", false, false},
		{"gateway supplies blank hint", idp + "&login_hint=", idp + "&login_hint=user%2Bvpn%40example.test", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(ClientOptions{Gateway: "vpn.example.test"})
			if err != nil {
				t.Fatal(err)
			}
			c.http.Jar.SetCookies(c.baseURL, []*http.Cookie{{Name: "private", Value: "cookie"}})
			c.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Hostname() != "vpn.example.test" || req.Header.Get("Cookie") != "" {
					t.Fatalf("unexpected SAML probe to %s with %d cookies", req.URL.Hostname(), len(req.Cookies()))
				}
				response := &http.Response{StatusCode: http.StatusFound, Header: make(http.Header), Body: http.NoBody}
				if tc.sameOriginHop && req.URL.Path == "/remote/saml/start" {
					response.Header.Set("Location", "/remote/saml/request")
					return response, nil
				}
				if tc.js {
					response.StatusCode = http.StatusOK
					response.Header.Add("Set-Cookie", "SVPNCOOKIE=; path=/remote; expires=Sun, 11 Mar 1984 12:00:00 GMT; secure; httponly")
					response.Header.Add("Set-Cookie", "SVPNNETWORKCOOKIE=; path=/remote/network; expires=Sun, 11 Mar 1984 12:00:00 GMT; secure; httponly")
					response.Header.Add("Set-Cookie", "old=; Max-Age=0")
					response.Body = io.NopCloser(strings.NewReader(`<html><body><script language="JavaScript">document.location.href='` +
						strings.ReplaceAll(tc.target, "&", "&amp;") + `';</script></body></html>`))
				} else {
					response.Header.Set("Location", tc.target)
				}
				return response, nil
			})
			if got := c.SAMLBrowserURL(context.Background(), start, hint); got != tc.want {
				t.Fatalf("SAML browser URL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSAMLBrowserURLFallback(t *testing.T) {
	const start = "https://vpn.example.test/remote/saml/start?login_hint=private-name"
	for _, tc := range []struct {
		name, location, cookie, body string
		wantCalls                    int
	}{
		{"cookie-bound redirect", "https://idp.example.test/saml2?SAMLRequest=private-request", "session=private-cookie", "", 1},
		{"live cookie overrides expiry", "https://idp.example.test/saml2?SAMLRequest=private-request", "session=private-cookie; Max-Age=60; Expires=Sun, 11 Mar 1984 12:00:00 GMT", "", 1},
		{"malformed cookie", "https://idp.example.test/saml2?SAMLRequest=private-request", "malformed", "", 1},
		{"external intermediary", "https://idp.example.test/login", "", "", 1},
		{"insecure redirect", "http://idp.example.test/saml2?SAMLRequest=private-request", "", "", 1},
		{"userinfo", "https://user@idp.example.test/saml2?SAMLRequest=private-request", "", "", 1},
		{"interactive form", "", "", `<form action="https://idp.example.test/saml2?SAMLRequest=private-request">`, 1},
		{"same-origin redirect loop", "/remote/saml/start", "", "", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(ClientOptions{Gateway: "vpn.example.test"})
			if err != nil {
				t.Fatal(err)
			}
			var trace bytes.Buffer
			c.SetDebugWriter(&trace)
			calls := 0
			c.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Hostname() != "vpn.example.test" {
					t.Fatalf("requested unexpected host %q", req.URL.Hostname())
				}
				header := make(http.Header)
				status := http.StatusOK
				if tc.location != "" {
					header.Set("Location", tc.location)
					status = http.StatusFound
				}
				if tc.cookie != "" {
					header.Add("Set-Cookie", tc.cookie)
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			if got := c.SAMLBrowserURL(context.Background(), start, "private-name"); got != start || calls != tc.wantCalls {
				t.Fatalf("browser URL = %q after %d calls", got, calls)
			}
			if trace.Len() == 0 || strings.Contains(trace.String(), "private") {
				t.Fatalf("debug fallback trace = %q", trace.String())
			}
			if got := c.SAMLBrowserURL(context.Background(), start, ""); got != start || calls != tc.wantCalls {
				t.Fatal("probe issued for login without a hint")
			}
		})
	}
}
