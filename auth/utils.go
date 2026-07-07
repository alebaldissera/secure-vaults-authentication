package auth

func int32ToByte(n int32) []byte {
	ret := make([]byte, 4)

	ret[0] = byte(n & 0xFF)
	ret[1] = byte((n >> 8) & 0xFF)
	ret[2] = byte((n >> 16) & 0xFF)
	ret[3] = byte((n >> 24) & 0xFF)

	return ret
}

func int32sToByte(values ...int32) []byte {
	ret := []byte{}

	for _, n := range values {
		ret = append(ret, int32ToByte(n)...)
	}

	return ret
}

func bytesToint32(b []byte) int32 {
	if len(b) != 4 {
		return 0
	}

	return int32(b[3])<<24 | int32(b[2])<<16 | int32(b[1])<<8 | int32(b[0])
}

func bytesToint32s(b []byte) []int32 {
	if len(b)%4 != 0 {
		return nil
	}

	ret := []int32{}

	for i := 0; i < len(b); i += 4 {
		ret = append(ret, bytesToint32(b[i:i+4]))
	}

	return ret
}
