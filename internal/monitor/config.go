package monitor

import (
	"errors"
	"net/netip"
	"net/url"
)

type Config struct {
	TargetURL       string
	IntervalSeconds int
	TimeoutSeconds  int
}

func (c Config) Validate() error {
	u, err := url.Parse(c.TargetURL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return errors.New("proto error")
	}
	if u.Hostname() == "" {
		return errors.New("hostname is not found")
	}
	if u.Port() != "" && u.Port() != "443" {
		return errors.New("port error")
	}
	if c.IntervalSeconds != 60 && c.IntervalSeconds != 300 && c.IntervalSeconds != 900 {
		return errors.New("intervalseconds just inpout 60,300,900")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 30 {
		return errors.New("timeoutseconds just small 1 seconds or bigger 30 seconds")
	}
	if u.User != nil {
		return errors.New("url hava username or password")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return errors.New("target URL must use a domain name")
	}
	return nil
}
