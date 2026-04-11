package main

import (
	"bytes"
	crand "crypto/rand"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

/* ================= CONFIG ================= */

type Config struct {
	Server struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	} `json:"server"`

	Auth struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"auth"`
}

var cfg Config
var key []byte

/* ================= PACKET ================= */

type Packet struct {
	SessionID uint32
	StreamID  uint16
	Flags     uint8
	Payload   []byte
}

const (
	FLAG_HELLO = 1
	FLAG_DATA  = 2
)

/* ================= ENCODE ================= */

func encode(p *Packet) []byte {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.BigEndian, p.SessionID)
	binary.Write(buf, binary.BigEndian, p.StreamID)
	buf.WriteByte(p.Flags)
	buf.Write(p.Payload)
	return buf.Bytes()
}

func decode(data []byte) *Packet {
	if len(data) < 7 {
		return nil
	}
	p := &Packet{}
	buf := bytes.NewReader(data)
	binary.Read(buf, binary.BigEndian, &p.SessionID)
	binary.Read(buf, binary.BigEndian, &p.StreamID)
	flag, _ := buf.ReadByte()
	p.Flags = flag
	p.Payload = make([]byte, buf.Len())
	buf.Read(p.Payload)
	return p
}

/* ================= CRYPTO ================= */

func deriveKey(password string) []byte {
	return pbkdf2.Key([]byte(password), []byte("halimun-secure"), 120000, 32, sha256.New)
}

func encrypt(k, data []byte) []byte {
	aead, _ := chacha20poly1305.New(k)
	nonce := make([]byte, aead.NonceSize())
	crand.Read(nonce)
	return append(nonce, aead.Seal(nil, nonce, data, nil)...)
}

func decrypt(k, data []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(k)
	ns := aead.NonceSize()
	return aead.Open(nil, data[:ns], data[ns:], nil)
}

/* ================= GLOBAL ================= */

var udpConn *net.UDPConn
var streamID uint16 = 1
var streamMu sync.Mutex

var streams = make(map[uint16]net.Conn)

/* ================= CONNECT SERVER ================= */

func connectServer() {

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	udpAddr, _ := net.ResolveUDPAddr("udp", addr)
	udpConn, _ = net.DialUDP("udp", nil, udpAddr)

	nonce := make([]byte, 16)
	crand.Read(nonce)

	h := hmac.New(sha256.New, key)
	h.Write(nonce)

	payload := fmt.Sprintf("%s|%s|%s",
		cfg.Auth.Username,
		hex.EncodeToString(nonce),
		hex.EncodeToString(h.Sum(nil)),
	)

	p := &Packet{Flags: FLAG_HELLO, Payload: []byte(payload)}

	udpConn.Write(encode(p))

	buf := make([]byte, 2048)
	n, _ := udpConn.Read(buf)

	if string(buf[:n]) != "OK" {
		fmt.Println("Auth failed")
		os.Exit(1)
	}

	fmt.Println("[CONNECTED TO SERVER]")

	go readLoop()
}

/* ================= READ LOOP ================= */

func readLoop() {
	buf := make([]byte, 4096)

	for {
		n, _ := udpConn.Read(buf)

		p := decode(buf[:n])
		if p == nil {
			continue
		}

		data, err := decrypt(key, p.Payload)
		if err != nil {
			continue
		}

		if conn, ok := streams[p.StreamID]; ok {
			conn.Write(data)
		}
	}
}

/* ================= SOCKS5 ================= */

func handleSocks(conn net.Conn) {

	defer conn.Close()

	buf := make([]byte, 262)

	// greeting
	io.ReadFull(conn, buf[:2])
	nmethods := int(buf[1])
	io.ReadFull(conn, buf[:nmethods])

	conn.Write([]byte{0x05, 0x00})

	// request
	io.ReadFull(conn, buf[:4])

	atyp := buf[3]

	var host string

	switch atyp {
	case 0x01:
		io.ReadFull(conn, buf[:4])
		host = net.IP(buf[:4]).String()
	case 0x03:
		io.ReadFull(conn, buf[:1])
		l := int(buf[0])
		io.ReadFull(conn, buf[:l])
		host = string(buf[:l])
	}

	io.ReadFull(conn, buf[:2])
	port := int(buf[0])<<8 | int(buf[1])

	target := fmt.Sprintf("%s:%d", host, port)

	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// assign stream
	streamMu.Lock()
	id := streamID
	streamID++
	streamMu.Unlock()

	streams[id] = conn

	msg := []byte("CONNECT " + target)

	p := &Packet{
		SessionID: 1,
		StreamID:  id,
		Flags:     FLAG_DATA,
		Payload:   encrypt(key, msg),
	}

	udpConn.Write(encode(p))

	// forward data
	go func() {
		tmp := make([]byte, 4096)
		for {
			n, err := conn.Read(tmp)
			if err != nil {
				return
			}

			p := &Packet{
				SessionID: 1,
				StreamID:  id,
				Flags:     FLAG_DATA,
				Payload:   encrypt(key, tmp[:n]),
			}

			udpConn.Write(encode(p))
		}
	}()
}

/* ================= MAIN ================= */

func main() {

	data, _ := os.ReadFile(os.Args[1])
	json.Unmarshal(data, &cfg)

	key = deriveKey(cfg.Auth.Password)

	connectServer()

	ln, _ := net.Listen("tcp", "127.0.0.1:1080")

	fmt.Println("[SOCKS5 READY :1080]")

	for {
		conn, _ := ln.Accept()
		go handleSocks(conn)
	}
}
