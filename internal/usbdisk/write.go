package usbdisk

import (
	"errors"
	"fmt"
	"io"
)

// Device är en öppnad disk.
type Device interface {
	io.WriterAt
	Sync() error
}

const (
	// chunk är hur mycket som skrivs åt gången.
	chunk = 4 << 20
	// headSize är början av imagen med partitionstabellen. Den skrivs sist,
	// så att operativsystemet inte ser och monterar partitioner medan resten
	// skrivs, och så att ett avbrutet USB-minne inte går att starta.
	headSize = 1 << 20
	// align är den storlek skrivningar avrundas uppåt till; Windows och
	// macOS kräver hela sektorer på råa diskar.
	align = 4096
)

// Write läser size byte från src och skriver dem till dev. progress anropas
// med antalet skrivna byte. Den sista biten fylls ut med nollor till en hel
// sektor.
func Write(dev Device, src io.Reader, size int64, progress func(int64)) error {
	if size <= 0 {
		return errors.New("imagen är tom")
	}
	headLen := int64(headSize)
	if size < headLen {
		headLen = size
	}
	head := make([]byte, roundUp(headLen))
	if _, err := io.ReadFull(src, head[:headLen]); err != nil {
		return fmt.Errorf("läsa imagen: %w", err)
	}
	done := headLen
	buf := make([]byte, chunk)
	for done < size {
		want := int64(chunk)
		if size-done < want {
			want = size - done
		}
		n, err := io.ReadFull(src, buf[:want])
		if err != nil {
			return fmt.Errorf("läsa imagen: %w", err)
		}
		w := roundUp(int64(n))
		clear(buf[n:w])
		if _, err := dev.WriteAt(buf[:w], done); err != nil {
			return fmt.Errorf("skriva till USB-minnet: %w", err)
		}
		done += int64(n)
		if progress != nil {
			progress(done - headLen)
		}
	}
	// Läs till slutet, så att källan kan kontrollera kontrollsumman innan
	// början skrivs.
	if n, err := io.Copy(io.Discard, src); err != nil {
		return fmt.Errorf("läsa imagen: %w", err)
	} else if n > 0 {
		return errors.New("imagen är större än väntat")
	}
	if _, err := dev.WriteAt(head, 0); err != nil {
		return fmt.Errorf("skriva till USB-minnet: %w", err)
	}
	if progress != nil {
		progress(size)
	}
	if err := dev.Sync(); err != nil {
		return fmt.Errorf("tömma skrivcachen: %w", err)
	}
	return nil
}

func roundUp(n int64) int64 {
	return (n + align - 1) / align * align
}
