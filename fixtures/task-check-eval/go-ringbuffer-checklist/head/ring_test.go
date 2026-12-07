package ring

import (
	"reflect"
	"testing"
)

func TestKeepsOnlyTheLastNValues(t *testing.T) {
	b := New(3)
	for i := 1; i <= 5; i++ {
		b.Push(i)
	}
	if got := b.Values(); !reflect.DeepEqual(got, []int{3, 4, 5}) {
		t.Fatalf("got %v", got)
	}
}

func TestValuesBeforeTheBufferIsFull(t *testing.T) {
	b := New(4)
	b.Push(7)
	b.Push(8)
	if got := b.Values(); !reflect.DeepEqual(got, []int{7, 8}) {
		t.Fatalf("got %v", got)
	}
}
