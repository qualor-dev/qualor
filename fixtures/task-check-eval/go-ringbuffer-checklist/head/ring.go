package ring

// Buffer keeps the last n values that were pushed, oldest first.
type Buffer struct {
	values []int
	next   int
	full   bool
}

// New returns a buffer for n values; n must be at least 1.
func New(n int) *Buffer {
	if n < 1 {
		panic("ring: size must be at least 1")
	}
	return &Buffer{values: make([]int, n)}
}

// Push adds a value and drops the oldest one when the buffer is full.
func (b *Buffer) Push(v int) {
	b.values[b.next] = v
	b.next++
	if b.next == len(b.values) {
		b.next = 0
		b.full = true
	}
}

// Values returns the kept values, oldest first.
func (b *Buffer) Values() []int {
	if !b.full {
		return append([]int(nil), b.values[:b.next]...)
	}
	out := append([]int(nil), b.values[b.next:]...)
	return append(out, b.values[:b.next]...)
}
