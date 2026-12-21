package usbdisk

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type recDev struct {
	f      *os.File
	writes []int64
}

func (d *recDev) WriteAt(p []byte, off int64) (int, error) {
	if len(p)%align != 0 || off%align != 0 {
		return 0, errors.New("ojusterad skrivning")
	}
	d.writes = append(d.writes, off)
	return d.f.WriteAt(p, off)
}
func (d *recDev) Sync() error { return d.f.Sync() }

func TestWrite(t *testing.T) {
	for _, size := range []int64{100, headSize, headSize + 1, 3*chunk + 12345} {
		img := make([]byte, size)
		for i := range img {
			img[i] = byte(i*7 + i/1000)
		}
		f, err := os.Create(filepath.Join(t.TempDir(), "disk"))
		if err != nil {
			t.Fatal(err)
		}
		dev := &recDev{f: f}
		var last int64
		if err := Write(dev, bytes.NewReader(img), size, func(n int64) { last = n }); err != nil {
			t.Fatalf("%d: %v", size, err)
		}
		if last != size {
			t.Errorf("%d: progress ended at %d", size, last)
		}
		if dev.writes[len(dev.writes)-1] != 0 {
			t.Errorf("%d: the start was not written last: %v", size, dev.writes)
		}
		got, _ := os.ReadFile(f.Name())
		if !bytes.Equal(got[:size], img) {
			t.Errorf("%d: the content does not match", size)
		}
		if int64(len(got))%align != 0 || bytes.Count(got[size:], []byte{0}) != len(got)-int(size) {
			t.Errorf("%d: the padding is wrong (%d bytes)", size, len(got))
		}
		_ = f.Close()
	}
}

type errReader struct{ r io.Reader }

func (e errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == io.EOF {
		return n, errors.New("the checksum does not match")
	}
	return n, err
}

// An error at the end (wrong checksum) means that the start is never written.
func TestWriteHeadNotWrittenOnError(t *testing.T) {
	size := int64(2*chunk + 5)
	f, _ := os.Create(filepath.Join(t.TempDir(), "disk"))
	defer func() { _ = f.Close() }()
	dev := &recDev{f: f}
	err := Write(dev, errReader{bytes.NewReader(make([]byte, size))}, size, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, w := range dev.writes {
		if w == 0 {
			t.Fatal("the start was written despite an error")
		}
	}
}
