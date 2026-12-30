//go:build darwin && cgo

package vpndns

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

static CFDictionaryRef dnsDictionary(const UInt8 *bytes, CFIndex length) {
    CFDataRef data = CFDataCreate(NULL, bytes, length);
    if (!data) return NULL;
    CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    if (plist && CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
        CFRelease(plist);
        return NULL;
    }
    return (CFDictionaryRef)plist;
}

static SCDynamicStoreRef installDNS(CFDictionaryRef changes, int *status) {
    const void *keys[] = { kSCDynamicStoreUseSessionKeys };
    const void *values[] = { kCFBooleanTrue };
    CFDictionaryRef options = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!options) { *status = kSCStatusFailed; return NULL; }
    SCDynamicStoreRef store = SCDynamicStoreCreateWithOptions(NULL, CFSTR("fortivpn"), options, NULL, NULL);
    CFRelease(options);
    if (!store || !SCDynamicStoreSetMultiple(store, changes, NULL, NULL)) {
        *status = SCError();
        if (store) CFRelease(store);
        return NULL;
    }
    return store;
}
*/
import "C"

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"unsafe"

	"github.com/Filippo125/fortivpn-go/internal/network"
)

const supported = true

// A standalone supplemental service has no IPv4/IPv6 entity. configd uses
// SupplementalMatchOrders (one per suffix), ignoring the regular SearchOrder.
func propertyList(rules []network.DNSRule) []byte {
	var id [16]byte
	rand.Read(id[:])
	var buf bytes.Buffer
	writeString := func(s string) {
		buf.WriteString("<string>")
		xml.EscapeText(&buf, []byte(s))
		buf.WriteString("</string>")
	}
	buf.WriteString(`<plist version="1.0"><dict>`)
	for i, rule := range rules {
		fmt.Fprintf(&buf, "<key>State:/Network/Service/fortivpn-%x-%d/DNS</key><dict>", id, i)
		buf.WriteString("<key>ServerAddresses</key><array>")
		for _, server := range rule.Servers {
			writeString(server.String())
		}
		buf.WriteString("</array><key>SupplementalMatchDomains</key><array>")
		for _, suffix := range rule.Domains {
			writeString(suffix)
		}
		buf.WriteString("</array><key>SupplementalMatchOrders</key><array>")
		for range rule.Domains {
			buf.WriteString("<integer>100</integer>")
		}
		buf.WriteString("</array></dict>")
	}
	buf.WriteString("</dict></plist>")
	return buf.Bytes()
}

func decodeChanges(data []byte) (C.CFDictionaryRef, error) {
	changes := C.dnsDictionary((*C.UInt8)(unsafe.Pointer(&data[0])), C.CFIndex(len(data)))
	if changes == 0 {
		return 0, errors.New("invalid macOS DNS property list")
	}
	return changes, nil
}

func releaseChanges(changes C.CFDictionaryRef) { C.CFRelease(C.CFTypeRef(changes)) }

func install(rules []network.DNSRule) (func(), error) {
	changes, err := decodeChanges(propertyList(rules))
	if err != nil {
		return nil, err
	}
	defer releaseChanges(changes)
	var status C.int
	store := C.installDNS(changes, &status)
	if store == 0 {
		return nil, fmt.Errorf("configure macOS VPN DNS: %s (%d)", C.GoString(C.SCErrorString(status)), status)
	}
	// Closing this session removes only its keys, including on process exit.
	return func() { C.CFRelease(C.CFTypeRef(store)) }, nil
}
