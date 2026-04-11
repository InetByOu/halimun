package core

func XOR(data []byte, key byte) {
	for i := range data {
		data[i] ^= key + byte(i%7)
	}
}
