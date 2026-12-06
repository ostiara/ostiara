package recording

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"strings"

	"gocloud.dev/blob"
	_ "gocloud.dev/blob/fileblob" // file:///path, for tests and a separate volume
	"gocloud.dev/gcerrors"
)

// Bucket keeps finished recordings in object storage, as <session id>.cast. It only adds and
// reads: it never overwrites or deletes, so the broker needs no more than that.
type Bucket struct {
	b   *blob.Bucket
	url string
}

// Stored says where a recording went, for the audit log.
type Stored struct {
	URL    string `json:"url"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// OpenBucket opens a bucket URL such as s3://name?region=eu-west-1, gs://name or
// azblob://container, using the cloud's usual credentials (workload identity, IRSA, ...).
func OpenBucket(ctx context.Context, url string) (*Bucket, error) {
	scheme, _, _ := strings.Cut(url, "://")
	if !cloudDrivers && scheme != "file" {
		return nil, fmt.Errorf("recordings bucket: this build of ostiara has no cloud storage drivers; run the broker from the container image, which has them")
	}
	b, err := blob.OpenBucket(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("recordings bucket: %w", err)
	}
	return &Bucket{b: b, url: url}, nil
}

// Check writes and reads nothing; it fails if the bucket can't be reached.
func (b *Bucket) Check(ctx context.Context) error {
	_, err := b.b.Exists(ctx, "ostiara-check")
	return err
}

func (b *Bucket) Close() error { return b.b.Close() }

func key(id string) string { return id + ".cast" }

// where names an object for people, without the URL's options: s3://name/2cd09933.cast.
func (b *Bucket) where(key string) string {
	base, _, _ := strings.Cut(b.url, "?")
	return strings.TrimSuffix(base, "/") + "/" + key
}

// Upload stores the recording at path. If one is already stored under id with the same
// content, e.g. an upload whose local delete failed, that counts as done.
func (b *Bucket) Upload(ctx context.Context, id, path string) (Stored, error) {
	sum, size, err := fileSum(path)
	if err != nil {
		return Stored{}, err
	}
	stored := Stored{URL: b.where(key(id)), Bytes: size, SHA256: sum}
	f, err := os.Open(path)
	if err != nil {
		return Stored{}, err
	}
	defer f.Close()
	err = b.b.Upload(ctx, key(id), f, &blob.WriterOptions{
		ContentType: "application/x-asciicast",
		Metadata:    map[string]string{"sha256": sum},
		IfNotExist:  true,
	})
	if err == nil {
		return stored, nil
	}
	attrs, aerr := b.b.Attributes(ctx, key(id))
	if aerr != nil {
		return Stored{}, fmt.Errorf("upload %s: %w", key(id), err)
	}
	if attrs.Metadata["sha256"] != sum || attrs.Size != size {
		return Stored{}, fmt.Errorf("upload %s: the bucket already holds a different recording under this name", key(id))
	}
	return stored, nil
}

// Open reads a stored recording; a missing one is fs.ErrNotExist.
func (b *Bucket) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	r, err := b.b.NewReader(ctx, key(id), nil)
	if gcerrors.Code(err) == gcerrors.NotFound {
		return nil, fs.ErrNotExist
	}
	return r, err
}

func fileSum(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, errors.Join(err, f.Close())
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
