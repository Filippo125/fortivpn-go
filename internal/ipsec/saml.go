package ipsec

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Filippo125/fortivpn-go/internal/samlcallback"
)

const (
	samlCallbackAddress = "127.0.0.1:8020"
	maxSAMLResponseSize = 1 << 20
)

// SAMLCredentials bind the browser callback to the UID sent to /saml_login.
// Only the client-generated UID is used as the session's EAP identity.
type SAMLCredentials struct {
	Username string
	UID      Secret
	Token    Secret
}

// SAMLAuthenticator completes FortiGate's external-browser IKE SAML exchange.
type SAMLAuthenticator struct {
	Gateway            string
	Port               uint16
	LoginHint          string
	OpenURL            func(string) error
	OnCallbackListener func(string)
	InsecureSkipVerify bool

	// HTTPClient is intended for tests. When nil, Authenticate creates a client
	// with the certificate policy selected by InsecureSkipVerify.
	HTTPClient *http.Client

	// CallbackAddress may select another IPv4 loopback port. FortiGate
	// external-browser profiles normally redirect to port 8020.
	CallbackAddress string
}

func (a *SAMLAuthenticator) Authenticate(ctx context.Context) (SAMLCredentials, error) {
	loginURL, err := a.loginURL()
	if err != nil {
		return SAMLCredentials{}, err
	}
	open := a.OpenURL
	if open == nil {
		return SAMLCredentials{}, errors.New("IPsec SAML requires a browser opener")
	}
	callbackAddress := a.CallbackAddress
	if callbackAddress == "" {
		callbackAddress = samlCallbackAddress
	}
	callbackHost, _, err := net.SplitHostPort(callbackAddress)
	if err != nil || callbackHost != "127.0.0.1" {
		return SAMLCredentials{}, errors.New("IPsec SAML callback must use an IPv4 loopback address")
	}
	listener, err := net.Listen("tcp4", callbackAddress)
	if err != nil {
		return SAMLCredentials{}, fmt.Errorf("start IPsec SAML callback listener on %s: %w", callbackAddress, err)
	}
	defer listener.Close()

	result := make(chan SAMLCredentials, 1)
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			credentials, callbackErr := credentialsFromSAMLCallback(r.URL.Query())
			if callbackErr != nil {
				http.Error(w, "Invalid SAML callback.", http.StatusBadRequest)
				return
			}
			select {
			case result <- credentials:
				samlcallback.WriteSuccess(w)
			default:
				http.Error(w, "SAML callback already received.", http.StatusConflict)
			}
		}),
	}
	serveResult := make(chan error, 1)
	serveDone := make(chan struct{})
	go func() {
		serveResult <- server.Serve(listener)
		close(serveDone)
	}()
	defer func() {
		shutdownContext, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
		<-serveDone
	}()

	callbackURL := "http://" + listener.Addr().String() + "/"
	if a.OnCallbackListener != nil {
		a.OnCallbackListener(callbackURL)
	}
	callbackPort := listener.Addr().(*net.TCPAddr).Port
	uid, err := newSAMLUID()
	if err != nil {
		return SAMLCredentials{}, err
	}
	startURL, err := a.requestStartURL(ctx, loginURL, callbackPort, uid)
	if err != nil {
		return SAMLCredentials{}, err
	}
	if err := open(startURL); err != nil {
		return SAMLCredentials{}, fmt.Errorf("open IPsec SAML browser: %w", err)
	}

	select {
	case credentials := <-result:
		credentials.UID = Secret(uid)
		return credentials, nil
	case err := <-serveResult:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return SAMLCredentials{}, errors.New("IPsec SAML callback listener stopped before authentication completed")
		}
		return SAMLCredentials{}, fmt.Errorf("IPsec SAML callback listener stopped: %w", err)
	case <-ctx.Done():
		return SAMLCredentials{}, fmt.Errorf("wait for IPsec SAML callback: %w", ctx.Err())
	}
}

func (a *SAMLAuthenticator) loginURL() (string, error) {
	gateway := strings.TrimSpace(a.Gateway)
	if gateway == "" || len(gateway) > 253 || strings.ContainsAny(gateway, "\x00\r\n/?#@:") || strings.IndexFunc(gateway, unicode.IsSpace) >= 0 {
		return "", errors.New("IPsec SAML requires a valid gateway hostname or address")
	}
	if a.Port == 0 {
		return "", errors.New("IPsec SAML requires a gateway port")
	}
	return (&url.URL{
		Scheme:     "https",
		Host:       net.JoinHostPort(gateway, strconv.Itoa(int(a.Port))),
		Path:       "/saml_login",
		ForceQuery: true,
	}).String(), nil
}

func (a *SAMLAuthenticator) requestStartURL(ctx context.Context, loginURL string, callbackPort int, uid string) (string, error) {
	form := url.Values{
		"UID":           {uid},
		"REDIRECT_PORT": {strconv.Itoa(callbackPort)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("create IPsec SAML start request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := a.HTTPClient
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: a.InsecureSkipVerify, // Explicit CLI opt-in for lab/self-signed gateways.
		}
		client = &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	response, err := client.Do(req)
	if err != nil {
		if !a.InsecureSkipVerify && strings.Contains(strings.ToLower(err.Error()), "certificate") {
			return "", fmt.Errorf("start IPsec SAML authentication: %w (install a trusted gateway certificate or use --saml-insecure for testing)", err)
		}
		return "", fmt.Errorf("start IPsec SAML authentication: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSAMLResponseSize+1))
	if err != nil {
		return "", fmt.Errorf("read IPsec SAML start response: %w", err)
	}
	if len(body) > maxSAMLResponseSize {
		return "", errors.New("IPsec SAML start response is too large")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("IPsec SAML start request returned HTTP %d", response.StatusCode)
	}
	return parseSAMLStartURL(string(body), a.LoginHint)
}

func newSAMLUID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate IPsec SAML UID: %w", err)
	}
	return strings.ToUpper(hex.EncodeToString(value)), nil
}

func parseSAMLStartURL(body, loginHint string) (string, error) {
	const marker = `<script language="JavaScript">`
	body = html.UnescapeString(body)
	if index := strings.Index(body, marker); index >= 0 {
		body = body[index+len(marker):]
	}
	start := strings.Index(body, "https://")
	if start < 0 {
		return "", errors.New("FortiGate IPsec SAML response did not contain a browser start URL")
	}
	end := len(body)
	for index, character := range body[start:] {
		if character == '"' || character == '\'' || character == ';' || character == '<' || unicode.IsSpace(character) {
			end = start + index
			break
		}
	}
	rawURL := body[start:end]
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || len(rawURL) > 16*1024 {
		return "", errors.New("FortiGate returned an invalid IPsec SAML browser start URL")
	}
	if hint := strings.TrimSpace(loginHint); hint != "" && !parsed.Query().Has("login_hint") {
		// Preserve the original encoding and order of signed SAML parameters.
		if parsed.RawQuery != "" && !strings.HasSuffix(parsed.RawQuery, "&") {
			parsed.RawQuery += "&"
		}
		parsed.RawQuery += "login_hint=" + url.QueryEscape(hint)
	}
	return parsed.String(), nil
}

func credentialsFromSAMLCallback(query url.Values) (SAMLCredentials, error) {
	username := strings.TrimSpace(query.Get("username"))
	if decoded, err := url.PathUnescape(username); err == nil {
		username = strings.TrimSpace(decoded)
	}
	token := strings.TrimSpace(query.Get("tokenid"))
	if !validSAMLValue(username) || !validSAMLValue(token) {
		return SAMLCredentials{}, errors.New("IPsec SAML callback is missing username or tokenid")
	}
	return SAMLCredentials{Username: username, Token: Secret(token)}, nil
}

func validSAMLValue(value string) bool {
	return value != "" && len(value) <= 4096 && !strings.ContainsAny(value, "\x00\r\n")
}
