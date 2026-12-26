package qr

import (
	"errors"

	qrcode "github.com/skip2/go-qrcode"
)

// Encode encodes content into a square QR module matrix with a 4-module quiet zone.
// It uses Medium error correction and falls back to Low if the payload exceeds Medium capacity.
func Encode(content string) ([][]bool, error) {
	if content == "" {
		return nil, errors.New("empty QR content")
	}
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		q, err = qrcode.New(content, qrcode.Low)
		if err != nil {
			return nil, err
		}
	}
	q.DisableBorder = false
	return q.Bitmap(), nil
}
