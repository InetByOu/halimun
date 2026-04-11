package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

/* ================= CONFIG ================= */

type Config struct {
	Listen string `json:"listen"`
	Security struct {
		Salt       string `json:"salt"`
		Iterations int    `json:"iterations"`
	} `json:"security"`
	Network struct {
		Keepalive int `json:"keepalive"`
	} `json:"network"`
}

var cfg Config

func loadConfig(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		panic(err)
	}
}

/* ================= USER ================= */

type User struct {
	Name        string `json:"name"`
	Password    string `json:"password"`
	ExpireAt    int64  `json:"expire_at"`
	IsAdmin     bool   `json:"is_admin"`
	ForceChange bool   `json:"force_change"`
}

type UserDB struct {
	Users []User `json:"users"`
}

var userDB UserDB
var userKeys = make(map[string][]byte)
var userMu sync.RWMutex

func loadUsers() {
	data, err := os.ReadFile("users.json")

	if err != nil || len(data) == 0 {
		createDefaultAdminAndStop()
		return
	}

	if err := json.Unmarshal(data, &userDB); err != nil || len(userDB.Users) == 0 {
		createDefaultAdminAndStop()
		return
	}

	userMu.Lock()
	defer userMu.Unlock()

	userKeys = make(map[string][]byte)

	for _, u := range userDB.Users {
		key := pbkdf2.Key(
			[]byte(u.Password),
			[]byte(cfg.Security.Salt),
			cfg.Security.Iterations,
			32,
			sha256.New,
		)
		userKeys[u.Name] = key
	}
}

func saveUsers() {
	userMu.Lock()
	defer userMu.Unlock()
	data, _ := json.MarshalIndent(userDB, "", "  ")
	_ = os.WriteFile("users.json", data, 0644)
}

/* ================= SECURITY ================= */

func createDefaultAdminAndStop() {

	userDB = UserDB{
		Users: []User{
			{
				Name:        "admin",
				Password:    "CHANGE_ME_NOW",
				IsAdmin:     true,
				ForceChange: true,
			},
		},
	}

	saveUsers()

	fmt.Println("[CRITICAL] Default admin created. Change password.")
	os.Exit(1)
}

func securityCheck() {

	if len(userDB.Users) == 0 {
		panic("no users")
	}

	for _, u := range userDB.Users {
		if u.IsAdmin {
			return
		}
	}

	panic("no admin user")
}

/* ================= AUTH ================= */

func validateUser(name string, nonce, mac []byte) ([]byte, bool) {

	userMu.RLock()
	defer userMu.RUnlock()

	for _, u := range userDB.Users {

		if u.Name != name {
			continue
		}

		if u.ExpireAt > 0 && time.Now().Unix() > u.ExpireAt {
			return nil, false
		}

		if u.ForceChange {
			return nil, false
		}

		key := userKeys[name]

		h := hmac.New(sha256.New, key)
		h.Write(nonce)

		if hmac.Equal(h.Sum(nil), mac) {
			return key, true
		}
	}

	return nil, false
}

/* ================= PACKET ================= */

type Packet struct {
	SessionID uint32
	StreamID  uint16
	Flags     uint8
	Payload   []byte
}

func encode(p *Packet) []byte {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.BigEndian, p.SessionID)
	binary.Write(buf, binary.BigEndian, p.StreamID)
	buf.WriteByte(p.Flags)
	buf.Write(p.Payload)
	return buf.Bytes()
}

func decode(data []byte) (*Packet, error) {

	if len(data) < 7 {
		return nil, fmt.Errorf("invalid packet")
	}

	p := &Packet{}
	buf := bytes.NewReader(data)

	if err := binary.Read(buf, binary.BigEndian, &p.SessionID); err != nil {
		return nil, err
	}
	if err := binary.Read(buf, binary.BigEndian, &p.StreamID); err != nil {
		return nil, err
	}

	flag, err := buf.ReadByte()
	if err != nil {
		return nil, err
	}

	p.Flags = flag
	p.Payload = make([]byte, buf.Len())
	buf.Read(p.Payload)

	return p, nil
}

/* ================= CRYPTO ================= */

func encrypt(key, data []byte) []byte {
	aead, _ := chacha20poly1305.New(key)
	nonce := make([]byte, aead.NonceSize())
	crand.Read(nonce)
	return append(nonce, aead.Seal(nil, nonce, data, nil)...)
}

func decrypt(key, data []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(key)
	ns := aead.NonceSize()
	if len(data) < ns {
		return nil, fmt.Errorf("invalid")
	}
	return aead.Open(nil, data[:ns], data[ns:], nil)
}

/* ================= SESSION ================= */

type Session struct {
	id      uint32
	addr    *net.UDPAddr
	udp     *net.UDPConn
	key     []byte
	streams map[uint16]net.Conn
	mu      sync.Mutex
}

var sessions sync.Map
var sid uint32
var sidMu sync.Mutex

/* ================= HANDSHAKE ================= */

func handleHello(conn *net.UDPConn, addr *net.UDPAddr, p *Packet) {

	parts := strings.Split(string(p.Payload), "|")
	if len(parts) != 3 {
		return
	}

	user := parts[0]
	cNonce, _ := hex.DecodeString(parts[1])
	mac, _ := hex.DecodeString(parts[2])

	key, ok := validateUser(user, cNonce, mac)
	if !ok {
		return
	}

	sidMu.Lock()
	sid++
	id := sid
	sidMu.Unlock()

	s := &Session{
		id:      id,
		addr:    addr,
		udp:     conn,
		key:     key,
		streams: make(map[uint16]net.Conn),
	}

	sessions.Store(addr.String(), s)

	conn.WriteToUDP([]byte("OK"), addr)
}

/* ================= STREAM ================= */

func (s *Session) openStream(id uint16, target string) {

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tcpConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}

	s.streams[id] = tcpConn

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := tcpConn.Read(buf)
			if err != nil {
				return
			}

			p := &Packet{
				SessionID: s.id,
				StreamID:  id,
				Flags:     2,
				Payload:   encrypt(s.key, buf[:n]),
			}

			s.udp.WriteToUDP(encode(p), s.addr)
		}
	}()
}

/* ================= HANDLER ================= */

func handlePacket(conn *net.UDPConn, addr *net.UDPAddr, data []byte) {

	p, err := decode(data)
	if err != nil {
		return
	}

	if p.Flags == 1 {
		handleHello(conn, addr, p)
		return
	}

	v, ok := sessions.Load(addr.String())
	if !ok {
		return
	}

	s := v.(*Session)

	s.mu.Lock()
	defer s.mu.Unlock()

	dec, err := decrypt(s.key, p.Payload)
	if err != nil {
		return
	}

	msg := string(dec)

	if strings.HasPrefix(msg, "CONNECT ") {
		s.openStream(p.StreamID, strings.TrimPrefix(msg, "CONNECT "))
		return
	}

	if c, ok := s.streams[p.StreamID]; ok {
		c.Write(dec)
	}
}

/* ================= MAIN ================= */

func main() {

	if len(os.Args) < 2 {
		fmt.Println("Usage: ./halimun-server config.json")
		return
	}

	loadConfig(os.Args[1])
	loadUsers()
	securityCheck()

	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		panic(err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		panic(err)
	}

	fmt.Println("[HALIMUN-EDDY FINAL CLEAN] running on", cfg.Listen)

	buf := make([]byte, 4096)

	for {
		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		go handlePacket(conn, client, append([]byte{}, buf[:n]...))
	}
}
