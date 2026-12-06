package recording

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testBucket(t *testing.T) *Bucket {
	t.Helper()
	b, err := OpenBucket(context.Background(), "file://"+t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func finished(t *testing.T, st Store, id, text string) Result {
	t.Helper()
	r, err := st.Create(id, "t", t0)
	if err != nil {
		t.Fatal(err)
	}
	r.Output([]byte(text))
	res, err := r.Close()
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func read(t *testing.T, st Store, id string) string {
	t.Helper()
	f, err := st.Open(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	return string(b)
}

func TestShipMovesARecordingToTheBucket(t *testing.T) {
	ctx := context.Background()
	st := Store{Dir: t.TempDir(), Bucket: testBucket(t)}
	res := finished(t, st, "2cd09933", "secret-output")

	if ids, _ := st.Unshipped(); len(ids) != 1 || ids[0] != "2cd09933" {
		t.Fatalf("unshipped = %v", ids)
	}
	stored, err := st.Ship(ctx, "2cd09933")
	if err != nil {
		t.Fatal(err)
	}
	if stored.SHA256 != res.SHA256 || stored.Bytes != res.Bytes || !strings.HasSuffix(stored.URL, "/2cd09933.cast") || strings.Contains(stored.URL, "?") {
		t.Fatalf("stored %+v, recorded %+v", stored, res)
	}
	if _, err := os.Stat(filepath.Join(st.Dir, "2cd09933.cast")); !os.IsNotExist(err) {
		t.Fatal("the local copy should be gone once shipped")
	}
	if got := read(t, st, "2cd09933"); !strings.Contains(got, "secret-output") {
		t.Fatalf("read back from the bucket: %q", got)
	}
	if _, err := st.Open(ctx, "aaaaaaaa"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing recording: %v", err)
	}
}

func TestBucketNeverOverwrites(t *testing.T) {
	ctx := context.Background()
	b := testBucket(t)
	st := Store{Dir: t.TempDir(), Bucket: b}
	finished(t, st, "2cd09933", "the real one")
	path, _ := st.Path("2cd09933")
	if _, err := b.Upload(ctx, "2cd09933", path); err != nil {
		t.Fatal(err)
	}
	// Uploaded but not deleted locally (say the broker died): shipping again is fine.
	if _, err := st.Ship(ctx, "2cd09933"); err != nil {
		t.Fatalf("same content again: %v", err)
	}
	// Different content under the same id is refused, and the stored one stays.
	other := Store{Dir: t.TempDir(), Bucket: b}
	finished(t, other, "2cd09933", "a forgery")
	if _, err := other.Ship(ctx, "2cd09933"); err == nil || !strings.Contains(err.Error(), "different recording") {
		t.Fatalf("overwrite: %v", err)
	}
	if got := read(t, st, "2cd09933"); !strings.Contains(got, "the real one") {
		t.Fatalf("stored recording changed: %q", got)
	}
}

func TestOpenFallsBackToDiskUntilShipped(t *testing.T) {
	st := Store{Dir: t.TempDir(), Bucket: testBucket(t)}
	finished(t, st, "2cd09933", "not shipped yet")
	if got := read(t, st, "2cd09933"); !strings.Contains(got, "not shipped yet") {
		t.Fatalf("got %q", got)
	}
}

func TestRecoverKeepsWhatACrashCutOff(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	r, _ := st.Create("2cd09933", "t", t0)
	r.Output([]byte("cut off"))
	r.f.Sync() // the broker dies here, before Close
	if ids, _ := st.Unshipped(); len(ids) != 0 {
		t.Fatalf("a recording in progress isn't finished: %v", ids)
	}
	ids, err := st.Recover()
	if err != nil || len(ids) != 1 || ids[0] != "2cd09933" {
		t.Fatalf("recover = %v, %v", ids, err)
	}
	if got := read(t, st, "2cd09933"); !strings.Contains(got, "cut off") {
		t.Fatalf("got %q", got)
	}
	if _, err := st.Create("2cd09933", "t", t0); err == nil {
		t.Fatal("must not start over a kept recording")
	}
}

func TestCloudURLNeedsTheImageBuild(t *testing.T) {
	if cloudDrivers {
		t.Skip("built with cloud drivers")
	}
	if _, err := OpenBucket(context.Background(), "s3://some-bucket"); err == nil || !strings.Contains(err.Error(), "container image") {
		t.Fatalf("got %v", err)
	}
}
