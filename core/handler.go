package core

import (
	"bytes"
	"net"
	"time"
)

func StartHandler(cfg *Config) {

	addr := net.UDPAddr{
		IP:   net.ParseIP(HANDLER_HOST),
		Port: cfg.Handler.Port,
	}

	conn, _ := net.ListenUDP("udp", &addr)

	for {
		buf := BufferPool.Get().([]byte)

		n, client, _ := conn.ReadFromUDP(buf)

		go func(data []byte) {
			process(conn, client, data[:n], cfg)
			BufferPool.Put(buf)
		}(buf)
	}
}

func process(server *net.UDPConn, client *net.UDPAddr, data []byte, cfg *Config) {

	parts := bytes.SplitN(data, []byte("|"), 3)
	if len(parts) < 3 {
		return
	}

	key := string(parts[0])
	target := string(parts[1])
	payload := parts[2]

	if cfg.Protocol.Obfs {
		XOR(payload, 0xAA)
	}

	sess, ok := GetSession(key)

	if !ok {
		conn, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		SetSession(key, conn)
		sess = &Session{Conn: conn}
	}

	sess.LastSeen = time.Now()

	sess.Conn.Write(payload)

	buf := make([]byte, 4096)
	n, err := sess.Conn.Read(buf)
	if err != nil {
		sess.Conn.Close()
		sessions.Delete(key)
		return
	}

	resp := buf[:n]

	if cfg.Protocol.Obfs {
		XOR(resp, 0xAA)
	}

	out := append([]byte(key+"|"), resp...)
	server.WriteToUDP(out, client)
}
