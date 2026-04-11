package core

import (
	"net"
	"sync"
)

const LISTEN_HOST = "0.0.0.0"
const HANDLER_HOST = "127.0.0.1"

type Bridge struct {
	handlerConn *net.UDPConn
	clientMap   sync.Map
}

func NewBridge(handlerPort int) *Bridge {

	conn, _ := net.ListenUDP("udp", nil)

	handlerAddr := &net.UDPAddr{
		IP:   net.ParseIP(HANDLER_HOST),
		Port: handlerPort,
	}

	conn.Connect(handlerAddr)

	b := &Bridge{
		handlerConn: conn,
	}

	go b.handleResponse()

	return b
}

func (b *Bridge) Forward(data []byte, client *net.UDPAddr) {

	key := client.String()
	b.clientMap.Store(key, client)

	packet := append([]byte(key+"|"), data...)
	b.handlerConn.Write(packet)
}

func (b *Bridge) handleResponse() {

	buf := make([]byte, 65535)

	for {
		n, _, _ := b.handlerConn.ReadFromUDP(buf)

		data := buf[:n]

		i := 0
		for ; i < len(data); i++ {
			if data[i] == '|' {
				break
			}
		}

		if i >= len(data) {
			continue
		}

		key := string(data[:i])
		payload := data[i+1:]

		val, ok := b.clientMap.Load(key)
		if !ok {
			continue
		}

		client := val.(*net.UDPAddr)

		conn, _ := net.DialUDP("udp", nil, client)
		conn.Write(payload)
		conn.Close()
	}
}
