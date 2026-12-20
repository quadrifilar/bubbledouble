//go:build windows && amd64

package wfp

import (
	"testing"
	"unsafe"
)

// TestWin64StructLayouts asserts that our Win64 WFP FFI structs match the exact Windows SDK sizes.
func TestWin64StructLayouts(t *testing.T) {
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"fwpmDisplayData0", unsafe.Sizeof(fwpmDisplayData0{}), 16},
		{"fwpByteBlob", unsafe.Sizeof(fwpByteBlob{}), 16},
		{"fwpmProvider0", unsafe.Sizeof(fwpmProvider0{}), 64},
		{"fwpmSubLayer0", unsafe.Sizeof(fwpmSubLayer0{}), 72},
		{"fwpValue0", unsafe.Sizeof(fwpValue0{}), 16},
		{"fwpmFilterCondition0", unsafe.Sizeof(fwpmFilterCondition0{}), 40},
		{"fwpmAction0", unsafe.Sizeof(fwpmAction0{}), 20},
		{"fwpmFilter0", unsafe.Sizeof(fwpmFilter0{}), 200},
		{"fwpV4AddrAndMask", unsafe.Sizeof(fwpV4AddrAndMask{}), 8},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("struct %s size = %d, want %d", c.name, c.got, c.want)
		}
	}
	if off := unsafe.Offsetof(fwpmFilter0{}.filterId); off != 176 {
		t.Errorf("fwpmFilter0.filterId offset = %d, want 176", off)
	}
}
