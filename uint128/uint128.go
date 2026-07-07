// This package contains a simple implementation of a 128-bit unsigned integer for storing an AES key.
package uint128

import (
	"fmt"
	"math/rand/v2"
)

type Uint128 struct {
	High uint64
	Low  uint64
}

func NewUint128(high, low uint64) Uint128 {
	return Uint128{
		High: high,
		Low:  low,
	}
}

func RandomUint128() Uint128 {
	high := rand.Uint64()
	low := rand.Uint64()
	return NewUint128(high, low)
}

func (u Uint128) XOR(other Uint128) Uint128 {
	return Uint128{
		High: u.High ^ other.High,
		Low:  u.Low ^ other.Low,
	}
}

func (u Uint128) ToBytes() []byte {
	bytes := make([]byte, 16)

	for i := 0; i < 8; i++ {
		bytes[i] = byte((u.High >> (56 - 8*i)) & 0xFF)
	}

	for i := 0; i < 8; i++ {
		bytes[8+i] = byte((u.Low >> (56 - 8*i)) & 0xFF)
	}

	return bytes
}

func Uint128FromBytes(bytes []byte) Uint128 {
	if len(bytes) != 16 {
		return Uint128{}
	}

	high := uint64(0)
	low := uint64(0)

	for i := 0; i < 8; i++ {
		high |= uint64(bytes[i]) << (56 - 8*i)
	}

	for i := 0; i < 8; i++ {
		low |= uint64(bytes[8+i]) << (56 - 8*i)
	}

	return NewUint128(high, low)
}

func (u Uint128) Equals(other Uint128) bool {
	return u.High == other.High && u.Low == other.Low
}

func (u Uint128) String() string {
	return fmt.Sprintf("0x%X", u.ToBytes())
}
