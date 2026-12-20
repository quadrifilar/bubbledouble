//go:build windows

package secrets

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData    = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData  = modCrypt32.NewProc("CryptUnprotectData")
	dpapiEntropy            = []byte("BubbleDouble-DPAPI-v1")
)

const (
	cryptProtectUIForbidden  = 0x01
	cryptProtectLocalMachine = 0x04
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

func blobToBytes(b dataBlob) []byte {
	if b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func protectBytes(plain []byte) ([]byte, error) {
	in := makeBlob(plain)
	ent := makeBlob(dpapiEntropy)
	var out dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		uintptr(unsafe.Pointer(&ent)),
		0,
		0,
		uintptr(cryptProtectLocalMachine|cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
	return blobToBytes(out), nil
}

func unprotectBytes(cipher []byte) ([]byte, error) {
	in := makeBlob(cipher)
	ent := makeBlob(dpapiEntropy)
	var out dataBlob
	r1, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		uintptr(unsafe.Pointer(&ent)),
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
	return blobToBytes(out), nil
}

// RestrictFileACL sets a protected DACL granting Full Control ONLY to SYSTEM and Administrators.
func RestrictFileACL(path string) error {
	// D:P = Protected DACL (no inherited ACEs), GA = Generic All, SY = SYSTEM, BA = Builtin Admins.
	return setProtectedSDDL(path, "D:P(A;;GA;;;SY)(A;;GA;;;BA)")
}

// RestrictDirACL sets a protected inheritable DACL on a directory granting Full Control ONLY to SYSTEM and Administrators.
func RestrictDirACL(dir string) error {
	// OICI = Object Inherit + Container Inherit so child runtime configs also stay admin/SYSTEM-only.
	return setProtectedSDDL(dir, "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")
}

func setProtectedSDDL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
