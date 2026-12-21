package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/klauspost/compress/zstd"
)

// ImageReader gives the USB image uncompressed. Each part is checked against
// the version file when it has been read, and the whole image when the last byte has been
// read: Read then returns an error instead of io.EOF if something does not match.
type ImageReader struct {
	parts *partsReader
	dec   *zstd.Decoder
	h     hash.Hash
	n     int64
	img   Image
	done  bool
}

// OpenImage starts fetching the USB image in the release m.
func (c *Client) OpenImage(ctx context.Context, m *Manifest) (*ImageReader, error) {
	if !m.HasImage() {
		return nil, fmt.Errorf("the release %s has no USB image", m.Version)
	}
	files := make([]File, 0, len(m.Image.Parts))
	for _, p := range m.Image.Parts {
		f, _ := m.File(p)
		files = append(files, f)
	}
	pr := &partsReader{ctx: ctx, c: c, m: m, files: files}
	dec, err := zstd.NewReader(pr, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	return &ImageReader{parts: pr, dec: dec, h: sha256.New(), img: m.Image}, nil
}

// Size is the image's uncompressed size.
func (r *ImageReader) Size() int64 { return r.img.Size }

func (r *ImageReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	n, err := r.dec.Read(p)
	r.h.Write(p[:n])
	r.n += int64(n)
	if r.n > r.img.Size {
		return 0, errors.New("the image is larger than the version file says")
	}
	if errors.Is(err, io.EOF) {
		if err := r.check(); err != nil {
			return 0, err
		}
		r.done = true
	}
	return n, err
}

func (r *ImageReader) check() error {
	if r.n != r.img.Size || hex.EncodeToString(r.h.Sum(nil)) != r.img.SHA256 {
		return errors.New("the image's size or checksum does not match")
	}
	return nil
}

// Finish reads the rest of the image and checks it. Called when all
// Size bytes have been read, so that the check is done even if nobody read to io.EOF.
func (r *ImageReader) Finish() error {
	if r.done {
		return nil
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	return nil
}

// Close cancels the fetch.
func (r *ImageReader) Close() error {
	r.dec.Close()
	return r.parts.Close()
}
