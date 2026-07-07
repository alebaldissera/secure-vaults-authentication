package auth

import (
	"crypto/sha512"
	"errors"
	"log/slog"
	"math/rand/v2"

	"github.com/alebaldissera/iot-auth/uint128"
)

type Device struct {
	BaseDevice
	Vault            []uint128.Uint128
	id               int32
	currentSessionId *int32
	k1               *uint128.Uint128
	t1               *uint128.Uint128
	c2               []int32
	r2               *uint128.Uint128
	t                *uint128.Uint128
	data             []byte // Data exchanged with the server
	updateVault      bool   // Flag to indicate if the vault should be updated after the handshake
}

func CreateDevice(baseDevice BaseDevice) Device {
	id := rand.Int32()

	vault := make([]uint128.Uint128, baseDevice.N)

	for i := int32(0); i < baseDevice.N; i++ {
		vault[i] = uint128.RandomUint128()
	}

	return Device{
		BaseDevice:       baseDevice,
		Vault:            vault,
		id:               id,
		currentSessionId: nil, // nil means no current session available
		k1:               nil,
		t1:               nil,
	}
}

func (this *Device) Id() int32 {
	return this.id
}

func (this *Device) StartHandshake() (error, []byte) {
	if this.currentSessionId != nil {
		slog.Error("There is a valid session already opened")
		return errors.New("There is a valid session already opened"), nil
	}

	slog.Debug("Starting auth handshake")

	sessionId := rand.Int32()
	this.currentSessionId = &sessionId

	payload := int32sToByte(this.id, sessionId)
	this.data = payload // Store the data exchanged with the server

	return nil, payload
}

func (this *Device) unmarshallM2(data []byte) (uint128.Uint128, []int32) {
	r1 := uint128.Uint128FromBytes(data[:16])
	c1 := bytesToint32s(data[16 : 16+4*this.P])

	return r1, c1
}

func (this *Device) ReceiveM2(message []byte) (error, []byte) {
	this.data = append(this.data, message...)
	r1, c1 := this.unmarshallM2(message)

	slog.Info("Received M2 from server",
		slog.Any("r1", r1),
		slog.Any("c1", c1),
	)

	k1 := this.generateKey(c1, this.Vault)

	this.k1 = &k1

	t1 := uint128.RandomUint128()
	this.t1 = &t1

	this.c2 = this.GenerateChallenge()
	r2 := uint128.RandomUint128()
	this.r2 = &r2

	slog.Info("Device",
		slog.Any("t1", *this.t1),
		slog.Any("challenge", this.c2),
		slog.Any("k1", *this.k1),
		slog.Any("r2", *this.r2))

	payload := r1.ToBytes()
	payload = append(payload, this.t1.ToBytes()...)
	payload = append(payload, int32sToByte(this.c2...)...)
	payload = append(payload, this.r2.ToBytes()...)

	encodedPayload := this.Enc(this.k1.ToBytes(), payload)
	this.data = append(this.data, encodedPayload...)

	return nil, encodedPayload
}

func (this *Device) unmarshallM4(data []byte) (uint128.Uint128, uint128.Uint128) {
	r2bytes := data[:16]
	t2bytes := data[16:]

	r2 := uint128.Uint128FromBytes(r2bytes)
	t2 := uint128.Uint128FromBytes(t2bytes)

	return r2, t2
}

func (this *Device) ReceiveM4(message []byte) error {
	this.data = append(this.data, message...)
	slog.Debug("Received M4 from server")

	if this.k1 == nil || this.t1 == nil {
		slog.Error("No valid session available. Aborting")
		return errors.New("No valid session available")
	}

	k2 := this.generateKey(this.c2, this.Vault)

	data := this.Denc(k2.XOR(*this.t1).ToBytes(), message)

	r2, t2 := this.unmarshallM4(data)

	if !r2.Equals(*this.r2) {
		slog.Error("Invalid r2. Aborting")
		return errors.New("Invalid r2")
	}

	t := t2.XOR(*this.t1)
	this.t = &t
	slog.Info("Device",
		slog.Any("t", *this.t),
		slog.Any("t2", t2),
		slog.Any("k1", *this.k1),
		slog.Any("k2", k2),
		slog.Any("t1", *this.t1),
		slog.Any("r2", *this.r2),
	)

	slog.Debug("Handshake completed successfully")
	return nil
}

func (this *Device) Send(data []byte) (error, []byte) {
	if this.t == nil {
		slog.Error("No valid session available. Aborting")
		return errors.New("No valid session available"), nil
	}

	this.updateVault = true // Set the flag to indicate that the vault should be updated after the handshake

	payload := this.Enc(this.t.ToBytes(), data)
	this.data = append(this.data, data...)

	slog.Debug("Sending data to server")
	return nil, payload
}

func (this *Device) Receive(data []byte) (error, []byte) {
	if this.t == nil {
		slog.Error("No valid session available. Aborting")
		return errors.New("No valid session available"), nil
	}

	this.updateVault = true
	this.data = append(this.data, data...)

	message := this.Denc(this.t.ToBytes(), data)

	return nil, message
}

func (this *Device) Close() error {
	if this.t == nil {
		slog.Error("No valid session available. Aborting")
		return errors.New("No valid session available")
	}

	// Update the vault for the device
	var data []byte
	for _, k := range this.Vault {
		data = append(data, k.ToBytes()...)
	}

	extendedHMAC := HMACExtended(sha512.New, this.data, data, len(this.Vault)*16)

	for i := 0; i < len(this.Vault); i++ {
		this.Vault[i] = this.Vault[i].XOR(uint128.Uint128FromBytes(extendedHMAC[i*16 : (i+1)*16]))
	}

	// Clean up the session data
	this.currentSessionId = nil
	this.k1 = nil
	this.t1 = nil
	this.c2 = nil
	this.r2 = nil
	this.t = nil
	this.data = nil
	this.updateVault = false

	slog.Info("Vault updated successfully for device", slog.Any("deviceId", this.id))

	return nil
}
