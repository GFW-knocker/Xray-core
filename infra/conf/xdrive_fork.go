package conf

import (
	"net/url"
	"strings"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// GFW-knocker: the settings of "s3" before #7811, which panels still write.
type xdriveS3Legacy struct {
	Endpoint  string `json:"endpoint"`
	Bucket    string `json:"bucket"`
	PathStyle *bool  `json:"pathStyle"`
}

// convertLegacy turns the settings from before #7811 into those of today. The
// names of the objects stay the same, so both ends can be updated on their own.
func (c *XDriveConfig) convertLegacy() error {
	if c.Service == "Google Drive" {
		errors.PrintDeprecatedFeatureWarning(`"service": "Google Drive"`, `"service": "google-drive"`)
		c.Service = "google-drive"
	}
	if c.Service != "s3" || c.S3 == nil || c.S3.xdriveS3Legacy == (xdriveS3Legacy{}) {
		return nil
	}
	old := c.S3.xdriveS3Legacy
	if c.Endpoint != "" || c.S3.Prefix != "" {
		return errors.New(`XDRIVE "endpoint" and "prefix" can't be combined with the old "endpoint", "bucket" and "pathStyle" of "s3"`)
	}
	if old.Endpoint == "" || old.Bucket == "" || c.RemoteFolder == "" {
		return errors.New(`the old settings of "s3" need "endpoint", "bucket" and "remoteFolder"`)
	}
	if strings.ContainsAny(old.Bucket, `/\`) {
		return errors.New(`invalid "bucket": `, old.Bucket)
	}
	u, err := url.Parse(old.Endpoint)
	if err != nil {
		return errors.New(`invalid "endpoint" of "s3"`).Base(err)
	}
	if old.PathStyle == nil || *old.PathStyle {
		u = u.JoinPath(url.PathEscape(old.Bucket))
	} else {
		if net.ParseIP(u.Hostname()) != nil {
			return errors.New(`"pathStyle": false needs a domain in "endpoint"`)
		}
		u.Host = old.Bucket + "." + u.Host
	}
	errors.PrintDeprecatedFeatureWarning(`"endpoint", "bucket" and "pathStyle" of "s3", and "remoteFolder"`, `"endpoint" of "xdriveSettings" and "prefix" of "s3"`)
	c.Endpoint, c.S3.Prefix, c.RemoteFolder = u.String(), c.RemoteFolder, ""
	c.S3.xdriveS3Legacy = xdriveS3Legacy{}
	return nil
}
