package core

import "sync"

var BufferPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 4096)
	},
}
