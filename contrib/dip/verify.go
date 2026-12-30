// Only the signature primitives are shared with DogeGo. Core computes
// the signature message, selects the suite and validates the spent outputs.
package main

import "C"
import (
	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/p521"
	"dogego/pqcrypto/shrincs"
	"unsafe"
)

//export DipVerify
func DipVerify(s C.int, pk unsafe.Pointer, n C.int, sig unsafe.Pointer, m C.int, digest unsafe.Pointer) C.int {
	k, b := C.GoBytes(pk, n), C.GoBytes(sig, m)
	var msg [32]byte
	copy(msg[:], C.GoBytes(digest, 32))
	var ok bool
	switch s {
	case 4:
		ok = shrincs.Verify(k, b, msg)
	case 5:
		ok = p521.Verify(k, msg[:], b)
	case 6:
		ok = falconpadded.Verify(k, msg[:], b)
	}
	if ok {
		return 1
	}
	return 0
}
func main() {}
