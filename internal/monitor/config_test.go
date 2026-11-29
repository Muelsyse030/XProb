package monitor

import "testing"

func TestConfigValidation(t *testing.T) {
	const target = "https://api.example.com/health"
	cases := []struct {
		name    string
		config  Config
		wantErr bool
	}{
		{name: "default port and one minute", config: Config{target, 60, 10}},
		{name: "explicit port and minimum timeout", config: Config{"https://api.example.com:443/health", 300, 1}},
		{name: "fifteen minutes and maximum timeout", config: Config{target, 900, 30}},
		{name: "invalid URL", config: Config{"https://api.example.com/%zz", 60, 10}, wantErr: true},
		{name: "HTTP scheme", config: Config{"http://api.example.com/health", 60, 10}, wantErr: true},
		{name: "relative URL", config: Config{"/health", 60, 10}, wantErr: true},
		{name: "missing hostname", config: Config{"https:///health", 60, 10}, wantErr: true},
		{name: "wrong port", config: Config{"https://api.example.com:8443/health", 60, 10}, wantErr: true},
		{name: "username in URL", config: Config{"https://user@api.example.com/health", 60, 10}, wantErr: true},
		{name: "username and password in URL", config: Config{"https://user:pass@api.example.com/health", 60, 10}, wantErr: true},
		{name: "IPv4 literal", config: Config{"https://192.0.2.10/health", 60, 10}, wantErr: true},
		{name: "IPv6 literal", config: Config{"https://[2001:db8::1]/health", 60, 10}, wantErr: true},
		{name: "unsupported interval", config: Config{target, 120, 10}, wantErr: true},
		{name: "zero timeout", config: Config{target, 60, 0}, wantErr: true},
		{name: "timeout above maximum", config: Config{target, 60, 31}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.Validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("validation returned %v, want error = %t", err, tc.wantErr)
			}
		})
	}
}
