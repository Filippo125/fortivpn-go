package fortinet

import (
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// FortiGate can issue an HTTP redirect or return a small JavaScript redirect
// page. Only recognize a literal location assignment, without executing script.
var samlLocationAssignment = regexp.MustCompile(`(?is)<script\b[^>]*>\s*(?:window|document)\.location(?:\.href)?\s*=\s*(?:"([^"<>\\\r\n]+)"|'([^'<>\\\r\n]+)')\s*;?\s*</script\s*>`)

// SAMLBrowserURL adds a username hint to the IdP's actual SAML request when
// the gateway supplies a redirect that can be handed to the external browser.
func (c *Client) SAMLBrowserURL(ctx context.Context, startURL, loginHint string) string {
	hint := strings.TrimSpace(loginHint)
	if hint == "" {
		return startURL
	}
	current, err := url.Parse(startURL)
	if err != nil || !sameHTTPSOrigin(current, c.baseURL) {
		return startURL
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for range 4 {
		next, err := c.samlGatewayRedirect(ctx, current)
		if err != nil {
			c.tracef("opening SAML gateway in browser: %s", err)
			return startURL
		}
		if next.Query().Get("SAMLRequest") != "" {
			c.tracef("opening identity provider's SAML request with a login hint")
			return samlURLWithHint(next, hint)
		}
		if !sameHTTPSOrigin(next, c.baseURL) {
			c.tracef("opening SAML gateway in browser: external redirect without a SAML request")
			return startURL
		}
		current = next
	}
	c.tracef("opening SAML gateway in browser: too many gateway redirects")
	return startURL
}

func sameHTTPSOrigin(a, b *url.URL) bool {
	return a.Scheme == "https" && a.User == nil && strings.EqualFold(a.Hostname(), b.Hostname()) &&
		(a.Port() == b.Port() || a.Port() == "" && b.Port() == "443" || a.Port() == "443" && b.Port() == "")
}

func (c *Client) samlGatewayRedirect(ctx context.Context, current *url.URL) (*url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), nil)
	if err != nil {
		return nil, errors.New("invalid gateway request")
	}
	req.Host = c.gatewayHostHeader()
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept-Encoding", "identity")
	// RoundTrip performs one request, with the configured TLS policy, and
	// does not attach cookies from the VPN client or follow redirects.
	resp, err := c.http.Transport.RoundTrip(req)
	if err != nil {
		return nil, errors.New("gateway request failed")
	}
	defer resp.Body.Close()
	// Some gateways clear previous VPN cookies before returning the IdP's
	// URL. A new session cookie, however, would be lost at browser handoff.
	now := time.Now()
	for _, header := range resp.Header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(header)
		if err != nil || len(cookie.Unparsed) != 0 {
			return nil, errors.New("gateway supplied an unrecognized cookie")
		}
		expired := cookie.MaxAge == 0 && !cookie.Expires.IsZero() && !cookie.Expires.After(now)
		if cookie.MaxAge >= 0 && !expired {
			return nil, errors.New("gateway requires cookies in the browser")
		}
	}
	var location string
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		location = resp.Header.Get("Location")
	case http.StatusOK:
		const maxPage = 128 << 10
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
		if err != nil || len(body) > maxPage {
			return nil, errors.New("cannot read gateway redirect page")
		}
		if match := samlLocationAssignment.FindSubmatch(body); match != nil {
			location = html.UnescapeString(string(match[1]) + string(match[2]))
		}
	default:
		return nil, errors.New("unexpected gateway response")
	}
	if location == "" {
		return nil, errors.New("gateway did not supply a simple SAML redirect")
	}
	next, err := current.Parse(location)
	if err != nil || next.Scheme != "https" || next.Hostname() == "" || next.User != nil || strings.Contains(location, "\\") {
		return nil, errors.New("unsupported gateway redirect")
	}
	return next, nil
}

func samlURLWithHint(u *url.URL, hint string) string {
	// Re-encoding the full query could invalidate the HTTP-Redirect signature.
	// Keep server-provided hints and all signed fields byte-for-byte.
	for _, value := range u.Query()["login_hint"] {
		if value != "" {
			return u.String()
		}
	}
	fields := strings.Split(u.RawQuery, "&")
	query := fields[:0]
	for _, field := range fields {
		key, _, _ := strings.Cut(field, "=")
		if decoded, _ := url.QueryUnescape(key); decoded != "login_hint" {
			query = append(query, field)
		}
	}
	u.RawQuery = strings.Join(append(query, "login_hint="+url.QueryEscape(hint)), "&")
	return u.String()
}
