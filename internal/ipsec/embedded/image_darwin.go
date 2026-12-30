//go:build fortivpn_embedded

package embedded

import _ "embed"

//go:embed charon
var image []byte
