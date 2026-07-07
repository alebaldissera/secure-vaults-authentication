package auth

import (
	"crypto/sha512"
	"errors"
	"log/slog"

	"github.com/alebaldissera/iot-auth/uint128"
)

type Server struct {
	BaseDevice
	KnownDevices map[int32][]uint128.Uint128 // map deviceId => device's vault
	r1           map[int32]uint128.Uint128   // map deviceId => device's r1
	c1           map[int32][]int32           // map deviceId => device's c1
	t            map[int32]uint128.Uint128   // map deviceId => device's t
	data         map[int32][]byte            // map deviceId => device's exchanged data
	updateVault  map[int32]bool              // map deviceId => flag to indicate if the vault should be updated after the handshake
}

func CreateServer(sharedVault BaseDevice) Server {
	return Server{
		BaseDevice:   sharedVault,
		KnownDevices: make(map[int32][]uint128.Uint128),
		r1:           make(map[int32]uint128.Uint128),
		c1:           make(map[int32][]int32),
		t:            make(map[int32]uint128.Uint128),
		data:         make(map[int32][]byte),
		updateVault:  make(map[int32]bool),
	}
}

func (this *Server) AddDeviceId(id int32, vault []uint128.Uint128) {
	this.KnownDevices[id] = vault
}

func unmarshallM1(data []byte) (int32, int32) {
	id := bytesToint32(data[:4])
	sessionId := bytesToint32(data[4:])

	return id, sessionId
}

func (this *Server) ReceiveM1(message []byte, device int32) (error, []byte) {
	slog.Debug("Received M1 from device")

	id, _ := unmarshallM1(message)

	if _, ok := this.KnownDevices[id]; !ok {
		slog.Error("Invalid device Id. Aborting")
		return errors.New("Invalid device Id"), nil
	}

	r1 := uint128.RandomUint128()

	this.r1[id] = r1

	c1 := this.GenerateChallenge()
	this.c1[id] = c1

	slog.Info("Server generated",
		slog.Any("r1", this.r1[id]),
		slog.Any("challenge", this.c1[id]))

	payload := append(r1.ToBytes(), int32sToByte(c1...)...)

	// Initialize the data and updateVault for the device
	this.data[id] = append(message, payload...)
	this.updateVault[id] = false

	slog.Debug("Sending challenge to device")

	return nil, payload
}

func (this *Server) unmarshallM3(data []byte) (uint128.Uint128, uint128.Uint128, []int32, uint128.Uint128) {
	r1bytes := data[:16]
	t2bytes := data[16:32]
	c2bytes := data[32 : 32+4*this.P]
	r2bytes := data[32+4*this.P:]

	r1 := uint128.Uint128FromBytes(r1bytes)
	t2 := uint128.Uint128FromBytes(t2bytes)
	c2 := bytesToint32s(c2bytes)
	r2 := uint128.Uint128FromBytes(r2bytes)

	return r1, t2, c2, r2
}

func (this *Server) ReceiveM3(message []byte, device int32) (error, []byte) {
	this.data[device] = append(this.data[device], message...)

	slog.Debug("Received M3 from device")
	C1 := this.c1[device]
	vault := this.KnownDevices[device]

	k1 := this.generateKey(C1, vault)

	data := this.Denc(k1.ToBytes(), message)

	r1, t1, c2, r2 := this.unmarshallM3(data)

	slog.Info("Server received M3",
		slog.Any("r1", r1),
		slog.Any("t1", t1),
		slog.Any("c2", c2),
		slog.Any("r2", r2),
		slog.Any("k1", k1),
	)

	if r1 != this.r1[device] {
		slog.Error("Invalid r1. Aborting")
		return errors.New("Invalid r1"), nil
	}

	k2 := this.generateKey(c2, vault)

	t2 := uint128.RandomUint128()

	slog.Debug("Sending challenge to device")

	this.t[device] = t1.XOR(t2)
	slog.Info("Server", slog.Any("t", this.t[device]))

	payload := this.Enc(k2.XOR(t1).ToBytes(), append(r2.ToBytes(), t2.ToBytes()...))
	this.data[device] = append(this.data[device], payload...)

	return nil, payload
}

func (this *Server) Receive(message []byte, device int32) (error, []byte) {
	t, ok := this.t[device]
	if !ok {
		return errors.New("Invalid device or session"), nil
	}

	this.data[device] = append(this.data[device], message...)
	this.updateVault[device] = true

	output := this.Denc(t.ToBytes(), message)
	return nil, output
}

func (this *Server) Send(message []byte, device int32) (error, []byte) {
	t, ok := this.t[device]
	if !ok {
		return errors.New("Invalid device or session"), nil
	}

	payload := this.Enc(t.ToBytes(), message)

	this.data[device] = append(this.data[device], message...)
	this.updateVault[device] = true

	return nil, payload
}

func (this *Server) Close(device int32) error {
	if u, ok := this.updateVault[device]; ok && u {
		// Update the vault for the device
		var data []byte
		for _, k := range this.KnownDevices[device] {
			data = append(data, k.ToBytes()...)
		}

		extendedHMAC := HMACExtended(sha512.New, this.data[device], data, len(this.KnownDevices[device])*16)

		for i := 0; i < len(this.KnownDevices[device]); i++ {
			this.KnownDevices[device][i] =
				this.KnownDevices[device][i].XOR(uint128.Uint128FromBytes(extendedHMAC[i*16 : (i+1)*16]))
		}

		// Clean up the session data for the device
		delete(this.r1, device)
		delete(this.c1, device)
		delete(this.t, device)
		delete(this.data, device)
		delete(this.updateVault, device)

		slog.Info("Vault updated successfully for device", slog.Any("deviceId", device))
		return nil
	}

	return errors.New("Invalid device or session")
}
