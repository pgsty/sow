package yumrepo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	crpm "github.com/cavaliergopher/rpm"
	"github.com/pgsty/sow/internal/workmetrics"
)

var ErrRPMChecksum = errors.New("RPM embedded checksum mismatch")

// RPMContent holds the authenticated identity and parsed headers of one RPM.
type RPMContent struct {
	pkg                   *crpm.Package
	SHA256, NeutralSHA256 string
	Size                  int64
	covered               bool
}

// readRPMContent streams the payload once. Only the bounded headers need to
// be held until the parser has identified the digest algorithms and ranges.
func readRPMContent(ctx context.Context, input io.Reader, dst io.Writer, neutral bool) (RPMContent, error) {
	reader := rpmReaderPool.Get().(*bufio.Reader)
	reader.Reset(&contextReader{ctx: ctx, r: input})
	defer func() {
		reader.Reset(nil)
		rpmReaderPool.Put(reader)
	}()
	probe, err := readRPMHeaders(reader)
	if err != nil {
		return RPMContent{}, err
	}
	return probe.finish(ctx, dst, neutral)
}

// RPMProbe owns the parsed headers and any read-ahead until the caller
// chooses a copy destination. The input must not be rewound in between.
type RPMProbe struct {
	pkg     *crpm.Package
	headers []byte
	payload io.Reader
}

// ProbeRPM reads only bounded headers. Call ReadContent to authenticate the
// same bytes and consume the rest of the stream after coordinate lookup.
func ProbeRPM(ctx context.Context, input io.Reader) (*RPMProbe, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return readRPMHeaders(bufio.NewReaderSize(&contextReader{ctx: ctx, r: input}, 16<<10))
}

func readRPMHeaders(reader io.Reader) (*RPMProbe, error) {
	var headers bytes.Buffer
	pkg, err := crpm.Read(io.TeeReader(reader, &headers))
	if err != nil {
		return nil, fmt.Errorf("%w: parse RPM: %w", ErrInvalidPackage, err)
	}
	if err := validatePackageSizeTags(pkg); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPackage, err)
	}
	start, end := pkg.HeaderRange()
	if end <= start || end != headers.Len() {
		return nil, fmt.Errorf("%w: invalid RPM header range", ErrInvalidPackage)
	}
	return &RPMProbe{pkg: pkg, headers: headers.Bytes(), payload: reader}, nil
}

// ReadContent computes both file and signature-neutral digests during copying.
func (p *RPMProbe) ReadContent(ctx context.Context, dst io.Writer) (RPMContent, error) {
	return p.finish(ctx, dst, true)
}

func (p *RPMProbe) finish(ctx context.Context, dst io.Writer, neutral bool) (RPMContent, error) {
	pkg, headers, reader := p.pkg, p.headers, p.payload
	start, end := pkg.HeaderRange()
	main := headers[start:end]
	bad := func(reason string) (RPMContent, error) {
		return RPMContent{}, fmt.Errorf("%w: %w: %s", ErrInvalidPackage, ErrRPMChecksum, reason)
	}
	headerOK := false
	for _, check := range []struct {
		tag     int
		newHash func() hash.Hash
	}{{269, sha1.New}, {273, sha256.New}} {
		if tag := pkg.Signature.GetTag(check.tag); tag != nil {
			h := check.newHash()
			h.Write(main)
			if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), tag.String()) {
				return bad(fmt.Sprintf("RPM header digest tag %d mismatch", check.tag))
			}
			headerOK = true
		}
	}

	full := sha256.New()
	full.Write(headers)
	writers := []io.Writer{full}
	if dst != nil {
		if n, err := dst.Write(headers); err != nil {
			return RPMContent{}, err
		} else if n != len(headers) {
			return RPMContent{}, io.ErrShortWrite
		}
		writers = append(writers, dst)
	}
	var body, legacy, payload hash.Hash
	if neutral {
		body = sha256.New()
		body.Write(main)
		writers = append(writers, body)
	}
	md5Tag := pkg.Signature.GetTag(1004)
	if md5Tag != nil {
		legacy = md5.New()
		legacy.Write(main)
		writers = append(writers, legacy)
	}
	tag, algo := pkg.Header.GetTag(rpmTagPayloadDigest), pkg.Header.GetTag(rpmTagPayloadDigestAlgo)
	var algorithm, want string
	if tag != nil || algo != nil {
		digests := tag.StringSlice()
		if len(digests) != 1 {
			return bad("expected one RPM payload digest")
		}
		want = digests[0]
		id := rpmHashSHA256 // v6 omits the algorithm for PAYLOADSHA256.
		if algo != nil {
			id = int(algo.Int64())
		}
		var err error
		payload, algorithm, _, err = rpmPayloadHasher(id)
		if err != nil {
			return RPMContent{}, fmt.Errorf("%w: %w", ErrInvalidPackage, err)
		}
		writers = append(writers, payload)
	}
	n, err := io.Copy(io.MultiWriter(writers...), reader)
	if err != nil {
		return RPMContent{}, err
	}
	total := int64(end) + n
	workmetrics.RecordFullPackageRead(ctx, total)
	if payload != nil && !strings.EqualFold(hex.EncodeToString(payload.Sum(nil)), want) {
		return bad(algorithm + " payload digest mismatch")
	}
	declared := tagInt(&pkg.Signature, 270)
	if declared == 0 {
		declared = tagInt(&pkg.Signature, 1000)
	}
	if declared != 0 && declared != total-int64(start) {
		return bad("RPM payload digest size mismatch")
	}
	if legacy != nil && !bytes.Equal(legacy.Sum(nil), md5Tag.Bytes()) {
		return bad("RPM MD5 digest mismatch")
	}
	result := RPMContent{pkg: pkg, SHA256: hex.EncodeToString(full.Sum(nil)), Size: total, covered: legacy != nil || (headerOK && payload != nil)}
	if body != nil {
		result.NeutralSHA256 = hex.EncodeToString(body.Sum(nil))
	}
	return result, ctx.Err()
}

// VerifyPackageDigests requires embedded coverage of both header and payload.
func VerifyPackageDigests(ctx context.Context, r io.ReadSeeker) (resultErr error) {
	if ctx == nil || r == nil {
		return fmt.Errorf("%w: nil RPM digest input", ErrInvalidPackage)
	}
	offset, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	defer func() {
		_, err := r.Seek(offset, io.SeekStart)
		resultErr = errors.Join(resultErr, err)
	}()
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return err
	}
	result, err := readRPMContent(ctx, r, nil, false)
	if err == nil && !result.covered {
		return fmt.Errorf("%w: RPM lacks supported header and payload digests", ErrInvalidPackage)
	}
	return err
}
