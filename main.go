package main

import (
	"log"
	"net"

	"halimun/core"
)

func main() {

	cfg, err := core.LoadConfig("config/config.json")
	if err != nil {
		log.Fatal(err)
	}

	bridge := core.NewBridge(cfg.Handler.Port)

	go core.StartHandler(cfg)
	go core.Cleanup(cfg.Network.Timeout)

	for port := cfg.Listen.PortRange.Start; port <= cfg.Listen.PortRange.End; port++ {

		go func(p int) {

			addr := net.UDPAddr{
				IP:   net.ParseIP(core.LISTEN_HOST),
				Port: p,
			}

			conn, err := net.ListenUDP("udp", &addr)
			if err != nil {
				return
			}

			buf := make([]byte, cfg.Network.BufferSize)

			for {
				n, client, err := conn.ReadFromUDP(buf)
				if err != nil {
					continue
				}

				go bridge.Forward(buf[:n], client)
			}

		}(port)
	}

	select {}
}
