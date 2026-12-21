package faketcp

import "sync"

const rawBufferSize = 2048

type rawBuffer struct {
	data []byte
}

func (b *rawBuffer) Release() {
	rawBufferPool.Put(b)
}

var rawBufferPool = sync.Pool{
	New: func() any {
		return &rawBuffer{data: make([]byte, rawBufferSize)}
	},
}
