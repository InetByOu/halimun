package core

import (
	"net"
	"sync"
	"time"
)

type Session struct {
	Conn     net.Conn
	LastSeen time.Time
}

var sessions sync.Map

func GetSession(key string) (*Session, bool) {
	val, ok := sessions.Load(key)
	if !ok {
		return nil, false
	}
	return val.(*Session), true
}

func SetSession(key string, conn net.Conn) {
	sessions.Store(key, &Session{
		Conn:     conn,
		LastSeen: time.Now(),
	})
}

func Cleanup(timeout int) {
	for {
		time.Sleep(30 * time.Second)
		sessions.Range(func(k, v interface{}) bool {
			s := v.(*Session)
			if time.Since(s.LastSeen).Seconds() > float64(timeout) {
				s.Conn.Close()
				sessions.Delete(k)
			}
			return true
		})
	}
}
