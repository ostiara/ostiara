//go:build buckets

package recording

// The broker image is built with -tags buckets; the CLI isn't, which keeps it a third the size.
import (
	_ "gocloud.dev/blob/azureblob" // azblob://container
	_ "gocloud.dev/blob/gcsblob"   // gs://bucket
	_ "gocloud.dev/blob/s3blob"    // s3://bucket, and S3-compatible stores via endpoint=
)

const cloudDrivers = true
