package samlcallback

import (
	"io"
	"net/http"
)

// WriteSuccess asks the browser to close the SAML tab after an accepted callback.
func WriteSuccess(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, `<!doctype html>
<title>FortiVPN</title>
<p>Authentication complete. You can close this tab.</p>
<script>window.close();</script>`)
}
