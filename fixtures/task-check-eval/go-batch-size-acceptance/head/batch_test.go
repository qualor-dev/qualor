package jobs

import (
	"reflect"
	"testing"
)

func TestSplitKeepsTheOrderAndTheRemainderLast(t *testing.T) {
	got, err := Split([]string{"a", "b", "c", "d", "e"}, 2)
	want := [][]string{{"a", "b"}, {"c", "d"}, {"e"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestSplitRefusesASizeOutsideOneToFiveHundred(t *testing.T) {
	for _, size := range []int{0, -1, 501} {
		if _, err := Split([]string{"a"}, size); err == nil {
			t.Fatalf("size %d was accepted", size)
		}
	}
}

func TestSplitOfNothingIsNothing(t *testing.T) {
	got, err := Split(nil, 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v %v", got, err)
	}
}
