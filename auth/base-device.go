package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha512"
	"io"
	"log/slog"
	"math/rand/v2"

	"github.com/alebaldissera/iot-auth/uint128"
)

// Shared parameters between the device and the server. They are used to create the vault and the challenges.
type BaseDevice struct {
	N int32 // Number of elements in the vault
	P int32
}

func CreateBaseDevice(n int32, p int32) BaseDevice {
	if !(p < n) {
		slog.Error("Invalid value for P. It should be P < N")
	}

	return BaseDevice{
		N: n,
		P: p,
	}
}

func (this *BaseDevice) GenerateChallenge() []int32 {
	c := make([]int32, this.P)
	for i := int32(0); i < this.P; i++ {
		c[i] = rand.Int32() % this.N
	}

	return c
}

func (this *BaseDevice) generateKey(challenge []int32, vault []uint128.Uint128) uint128.Uint128 {
	k := uint128.NewUint128(0, 0)

	for _, i := range challenge {
		k = k.XOR(vault[i])
	}

	return k
}

func (this *BaseDevice) Enc(key, data []byte) []byte {
	block, err := aes.NewCipher(key)

	if err != nil {
		slog.Error("Error creating cipher:", slog.Any("error", err))
	}

	padding := aes.BlockSize - len(data)%aes.BlockSize
	padtext := append(data, bytes.Repeat([]byte{byte(padding)}, padding)...)

	ciphertext := make([]byte, aes.BlockSize+len(padtext))
	iv := ciphertext[:aes.BlockSize]

	_, err = io.ReadFull(crand.Reader, iv)
	if err != nil {
		slog.Error("Error reading random number generator:", slog.Any("error", err))
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext[aes.BlockSize:], padtext)

	return ciphertext
}

func (this *BaseDevice) Denc(key, data []byte) []byte {
	block, _ := aes.NewCipher(key)

	iv := data[:aes.BlockSize]
	data = data[aes.BlockSize:]

	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(data, data)

	// Unpad
	padding := int(data[len(data)-1])
	return data[:len(data)-padding]
}

func (this *BaseDevice) UpdateVault(
	exchangedData []byte,
	currentVault []uint128.Uint128,
) []uint128.Uint128 {
	// Convert the current vault to bytes
	var currentVaultBytes []byte
	for _, i := range currentVault {
		currentVaultBytes = append(currentVaultBytes, i.ToBytes()...)
	}

	// Uses exchangedData as the key to create a HMAC of the current vault
	digestor := hmac.New(sha512.New, exchangedData)
	digestor.Write(currentVaultBytes)
	h := digestor.Sum(nil)

	currentVaultSizeInBytes := len(currentVaultBytes)
	paddingSize := len(h) - currentVaultSizeInBytes%len(h)

	// Padding with 0 to the end
	currentVaultBytes = append(currentVaultBytes, bytes.Repeat([]byte{0}, paddingSize)...)

	// XOR the vault with the HMAC output
	for i := 0; i < len(currentVaultBytes); i++ {
		currentVaultBytes[i] ^= h[i%len(h)]
	}

	// Convert back to []uint128.Uint128
	var updatedVault []uint128.Uint128
	for i := 0; i < currentVaultSizeInBytes; i += 16 {
		updatedVault = append(updatedVault, uint128.Uint128FromBytes(currentVaultBytes[i:i+16]))
	}

	return updatedVault
}
