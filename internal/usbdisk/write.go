package usbdisk

import (
	"errors"
	"fmt"
	"io"
)

// Device is an opened disk.
type Device interface {
	io.WriterAt
	Sync() error
}

const (
	// chunk is how much is written at a time.
	chunk = 4 << 20
	// headSize is the start of the image with the partition table. It is written last,
	// so that the operating system does not see and mount partitions while the rest
	// is written, and so that an interrupted USB stick cannot be booted.
	headSize = 1 << 20
	// align is the size writes are rounded up to; Windows and
	// macOS need whole sectors on raw disks.
	align = 4096
)

// Write reads size bytes from src and writes them to dev. progress is called
// with the number of bytes written. The last part is padded with zeros to a whole
// sector.
func Write(dev Device, src io.Reader, size int64, progress func(int64)) error {
	if size <= 0 {
		return errors.New("the image is empty")
	}
	headLen := int64(headSize)
	if size < headLen {
		headLen = size
	}
	head := make([]byte, roundUp(headLen))
	if _, err := io.ReadFull(src, head[:headLen]); err != nil {
		return fmt.Errorf("read the image: %w", err)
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
			return fmt.Errorf("read the image: %w", err)
		}
		w := roundUp(int64(n))
		clear(buf[n:w])
		if _, err := dev.WriteAt(buf[:w], done); err != nil {
			return fmt.Errorf("write to the USB stick: %w", err)
		}
		done += int64(n)
		if progress != nil {
			progress(done - headLen)
		}
	}
	// Read to the end, so that the source can check the checksum before
	// the start is written.
	if n, err := io.Copy(io.Discard, src); err != nil {
		return fmt.Errorf("read the image: %w", err)
	} else if n > 0 {
		return errors.New("the image is larger than expected")
	}
	if _, err := dev.WriteAt(head, 0); err != nil {
		return fmt.Errorf("write to the USB stick: %w", err)
	}
	if progress != nil {
		progress(size)
	}
	if err := dev.Sync(); err != nil {
		return fmt.Errorf("flush the write cache: %w", err)
	}
	return nil
}

func roundUp(n int64) int64 {
	return (n + align - 1) / align * align
}
