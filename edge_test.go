package argon2id

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

// deriveKeyInOrder is deriveKey with the lanes filled one after another.
// Filling them at the same time must give the very same bytes.
func deriveKeyInOrder(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	laneCount := uint32(threads)
	memBlocks := memory
	if memBlocks < 2*argonSyncPoints*laneCount {
		memBlocks = 2 * argonSyncPoints * laneCount
	}
	memBlocks = (memBlocks / (argonSyncPoints * laneCount)) * (argonSyncPoints * laneCount)
	cols := memBlocks / laneCount
	segments := cols / argonSyncPoints

	B := make([]argonBlock, memBlocks)
	h0 := initHash(password, salt, nil, nil, time, memory, laneCount, keyLen)
	initBlocks(B, h0, laneCount, cols)
	for pass := uint32(0); pass < time; pass++ {
		for slice := uint32(0); slice < argonSyncPoints; slice++ {
			for lane := uint32(0); lane < laneCount; lane++ {
				fillSegment(B, pass, slice, lane, laneCount, cols, segments, memBlocks, time)
			}
		}
	}

	var c argonBlock
	copy(c[:], B[cols-1][:])
	for lane := uint32(1); lane < laneCount; lane++ {
		last := &B[lane*cols+cols-1]
		for i := range c {
			c[i] ^= last[i]
		}
	}
	var block [1024]byte
	blockToBytes(&block, &c)
	out := make([]byte, keyLen)
	blake2bLong(out, block[:])
	return out
}

func TestLanesInParallelMatchLanesInOrder(t *testing.T) {
	password := []byte("correct horse battery staple")
	salt := bytes.Repeat([]byte{0x5a}, 16)

	for _, threads := range []uint8{1, 2, 3, 4, 7, 16} {
		for _, memory := range []uint32{8, 64, 100, 513, 2048} {
			for _, time := range []uint32{1, 2, 3} {
				for _, keyLen := range []uint32{16, 32, 100} {
					want := deriveKeyInOrder(password, salt, time, memory, threads, keyLen)
					got := deriveKey(password, salt, nil, nil, time, memory, threads, keyLen)
					if !bytes.Equal(got, want) {
						t.Fatalf("p=%d m=%d t=%d len=%d: %x, in order %x", threads, memory, time, keyLen, got, want)
					}
				}
			}
		}
	}
}

// Hashers with several lanes can be used from many goroutines at once.
func TestManyLanesFromManyGoroutines(t *testing.T) {
	h := New(WithMemory(512), WithTime(2), WithThreads(4))
	password := []byte("s3cret")
	encoded, err := h.Hash(password)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := h.Verify(encoded, password); err != nil {
				errs <- fmt.Errorf("goroutine %d: %w", i, err)
			}
			if err := h.Verify(encoded, []byte("wrong")); err != ErrMismatch {
				errs <- fmt.Errorf("goroutine %d: a wrong password gave %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func BenchmarkLanes(b *testing.B) {
	password := []byte("correct horse battery staple")
	salt := bytes.Repeat([]byte{0x5a}, 16)
	for _, threads := range []uint8{1, 2, 4} {
		b.Run(fmt.Sprintf("p=%d", threads), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				deriveKey(password, salt, nil, nil, 2, 16*1024, threads, 32)
			}
		})
	}
}
