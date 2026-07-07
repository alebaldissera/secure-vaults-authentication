package auth

import (
	"bytes"
	"testing"
)

func TestUtils(t *testing.T) {
	t.Run("int32ToByte", func(t *testing.T) {
		if bytes.Compare([]byte{0x01, 0x00, 0x00, 0x00}, int32ToByte(1)) != 0 {
			t.Errorf("Expected %v, got %v", []byte{0x01, 0x00, 0x00, 0x00}, int32ToByte(1))
		}
		if bytes.Compare([]byte{0xFF, 0xFF, 0xFF, 0xFF}, int32ToByte(-1)) != 0 {
			t.Errorf("Expected %v, got %v", []byte{0xFF, 0xFF, 0xFF, 0xFF}, int32ToByte(-1))
		}
		if bytes.Compare([]byte{0x00, 0x00, 0x00, 0x00}, int32ToByte(0)) != 0 {
			t.Errorf("Expected %v, got %v", []byte{0x00, 0x00, 0x00, 0x00}, int32ToByte(0))
		}
	})

	t.Run("int32sToByte", func(t *testing.T) {
		if bytes.Compare([]byte{0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}, int32sToByte(1, 2)) != 0 {
			t.Errorf("Expected %v, got %v", []byte{0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}, int32sToByte(1, 2))
		}
		if bytes.Compare([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00}, int32sToByte(-1, 0)) != 0 {
			t.Errorf("Expected %v, got %v", []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00}, int32sToByte(-1, 0))
		}
	})

	t.Run("bytesToint32", func(t *testing.T) {
		if bytesToint32([]byte{0x01, 0x00, 0x00, 0x00}) != 1 {
			t.Errorf("Expected %v, got %v", 1, bytesToint32([]byte{0x01, 0x00, 0x00, 0x00}))
		}
		if bytesToint32([]byte{0xFF, 0xFF, 0xFF, 0xFF}) != -1 {
			t.Errorf("Expected %v, got %v", -1, bytesToint32([]byte{0xFF, 0xFF, 0xFF, 0xFF}))
		}
		if bytesToint32([]byte{0x00, 0x00, 0x00, 0x00}) != 0 {
			t.Errorf("Expected %v, got %v", 0, bytesToint32([]byte{0x00, 0x00, 0x00, 0x00}))
		}
	})

	t.Run("bytesToint32s", func(t *testing.T) {
		n1 := bytesToint32s([]byte{0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00})

		if n1[0] != 1 || n1[1] != 2 {
			t.Errorf("Expected %v, got %v", []int32{1, 2}, n1)
		}
		n2 := bytesToint32s([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00})
		if n2[0] != -1 || n2[1] != 0 {
			t.Errorf("Expected %v, got %v", []int32{-1, 0}, n2)
		}
	})
}
