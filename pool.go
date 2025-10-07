package dns

import (
	"strings"
	"sync"
)

// Pooler is an interface that mimics a sync.Pool, but allows for different implementations.
type Pooler interface {
	// Get returns a (newly allocated) byte slice.
	Get() []byte
	// Put returns the byte slice.
	Put([]byte)
}

// Pool is the default pool used. The allocation size used is [server.UDPSize], if TCP allocation stay below
// this value too, it is also used for that.
type Pool struct {
	size int
	pool sync.Pool
}

func (p *Pool) Get() []byte { return p.pool.Get().([]byte) }

func (p *Pool) Put(b []byte) {
	if len(b) > p.size {
		return
	}
	p.pool.Put(b)
}

// NewPool returns a new Pooler of size.
func NewPool(size int) *Pool {
	return &Pool{
		size: size,
		pool: sync.Pool{
			New: func() any { return make([]byte, size) },
		},
	}
}

// noopPool is a Pooler that just allocates and does not cache.
type noopPool struct {
	size int
}

func (n *noopPool) Get() []byte { return make([]byte, n.size) }
func (n *noopPool) Put([]byte)  {}

func newNoopPool(size int) *noopPool { return &noopPool{size: size} }

// BuilderPooler is an interface that mimics a sync.Pool, but allows for different implementations.
type BuilderPooler interface {
	// Get returns a (newly allocated) byte slice.
	Get() strings.Builder
	// Put returns the byte slice.
	Put(strings.Builder)
}

type BuilderPool struct {
	pool sync.Pool
}

func (b *BuilderPool) Get() strings.Builder {
	return b.pool.Get().(strings.Builder)
}

func (b *BuilderPool) Put(sb strings.Builder) {
	sb.Reset()
	b.pool.Put(sb)
}

// NewBuilderPool returns a new BuilderPooler.
func NewBuilderPool() *BuilderPool {
	return &BuilderPool{
		pool: sync.Pool{
			New: func() any { return strings.Builder{} },
		},
	}
}
