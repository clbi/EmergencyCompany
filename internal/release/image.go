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

// ImageReader ger USB-imagen okomprimerad. Varje del kontrolleras mot
// versionsfilen när den lästs klart, och hela imagen när den sista byten är
// läst: Read returnerar då ett fel i stället för io.EOF om något inte stämmer.
type ImageReader struct {
	parts *partsReader
	dec   *zstd.Decoder
	h     hash.Hash
	n     int64
	img   Image
	done  bool
}

// OpenImage börjar hämta USB-imagen i releasen m.
func (c *Client) OpenImage(ctx context.Context, m *Manifest) (*ImageReader, error) {
	if !m.HasImage() {
		return nil, fmt.Errorf("releasen %s har ingen USB-image", m.Version)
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

// Size är imagens okomprimerade storlek.
func (r *ImageReader) Size() int64 { return r.img.Size }

func (r *ImageReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	n, err := r.dec.Read(p)
	r.h.Write(p[:n])
	r.n += int64(n)
	if r.n > r.img.Size {
		return 0, errors.New("imagen är större än versionsfilen anger")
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
		return errors.New("imagens storlek eller kontrollsumma stämmer inte")
	}
	return nil
}

// Finish läser resten av imagen och kontrollerar den. Anropas när alla
// Size byte är lästa, så att kontrollen görs även om ingen läst till io.EOF.
func (r *ImageReader) Finish() error {
	if r.done {
		return nil
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	return nil
}

// Close avbryter hämtningen.
func (r *ImageReader) Close() error {
	r.dec.Close()
	return r.parts.Close()
}
