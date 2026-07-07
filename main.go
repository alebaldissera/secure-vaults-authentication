package main

import (
	"log/slog"

	"github.com/alebaldissera/iot-auth/auth"
)

func main() {
	vault := auth.CreateBaseDevice(10, 5)

	server := auth.CreateServer(vault)
	device := auth.CreateDevice(vault)

	server.AddDeviceId(device.Id(), device.Vault)

	err, m1 := device.StartHandshake()
	if err != nil {
		panic(err)
	}

	err, m2 := server.ReceiveM1(m1, device.Id())
	if err != nil {
		panic(err)
	}

	err, m3 := device.ReceiveM2(m2)
	if err != nil {
		panic(err)
	}

	err, m4 := server.ReceiveM3(m3, device.Id())
	if err != nil {
		panic(err)
	}

	err = device.ReceiveM4(m4)
	if err != nil {
		panic(err)
	}

	err, msg := device.Send([]byte("Ping"))
	_, decrypted := server.Receive(msg, device.Id())
	slog.Info("Message received", slog.Any("Server", decrypted))

	err, msg = server.Send([]byte("Pong"), device.Id())
	_, decrypted = device.Receive(msg)
	slog.Info("Message received", slog.Any("Device", decrypted))

	device.Close()
	server.Close(device.Id())

	slog.Info("Vaults", slog.Any("Device", device.Vault), slog.Any("Server", server.KnownDevices[device.Id()]))
}
