package monitor

import (
	"strings"

	"golang.org/x/net/idna"
)

func NormalizeHostname(hostname string) (string, error) {
	var hostnameProfile = idna.New(
		idna.MapForLookup(),
		idna.BidiRule(),
		idna.VerifyDNSLength(true),
	)
	hostname, err := hostnameProfile.ToASCII(hostname)
	if err != nil {
		return "", err
	}
	lowhostname := strings.ToLower(hostname)
	return lowhostname, nil
}
