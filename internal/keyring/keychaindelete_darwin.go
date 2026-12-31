//go:build darwin && cgo

package keyring

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

// SecKeychainItemDelete is deprecated and has no replacement that does this.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus angouDeleteItem(const char *service, const char *account) {
	CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	OSStatus status = errSecParam;
	if (s != NULL && a != NULL) {
		const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecMatchLimit, kSecReturnRef};
		const void *values[] = {kSecClassGenericPassword, s, a, kSecMatchLimitOne, kCFBooleanTrue};
		CFDictionaryRef query = CFDictionaryCreate(NULL, keys, values, 5,
			&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		CFTypeRef item = NULL;
		status = SecItemCopyMatching(query, &item);
		if (status == errSecSuccess) {
			status = SecKeychainItemDelete((SecKeychainItemRef)item);
			CFRelease(item);
		}
		CFRelease(query);
	}
	if (s != NULL) CFRelease(s);
	if (a != NULL) CFRelease(a);
	return status;
}
#pragma clang diagnostic pop
*/
import "C"

import (
	"unsafe"

	gokeychain "github.com/keybase/go-keychain"
)

// errInvalidOwnerEdit is errSecInvalidOwnerEdit, SecItemDelete's answer for an
// item another program made.
const errInvalidOwnerEdit = gokeychain.Error(-25244)

// deleteForeignItem deletes an item that another program made. macOS counts
// every unsigned build of angou as a program of its own, so after an upgrade
// that is every entry already on the machine. The secret is not read, so this
// raises no dialog.
func deleteForeignItem(service, account string) error {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	if status := C.angouDeleteItem(s, a); status != C.errSecSuccess {
		return gokeychain.Error(status)
	}
	return nil
}
