package conf

import (
	"strings"
	"testing"
)

// tunnelESPOuterMTU extracts the ESP outer-MTU override pair from a loaded
// conf, whichever shape it is.
func tunnelESPOuterMTU(t *testing.T, v any) (int, bool) {
	t.Helper()
	switch cc := v.(type) {
	case *Client:
		return cc.Shared.ESPOuterMTU, cc.Shared.ESPOuterMTUSet
	case *Server:
		return cc.Shared.ESPOuterMTU, cc.Shared.ESPOuterMTUSet
	default:
		t.Fatalf("unexpected conf type %T", v)
		return 0, false
	}
}

// TestConfTunnelESPOuterMTU pins the ruled ESP outer-MTU override intake (the
// owner's ruling of 2026-12-15): the key loads on both conf shapes within the
// link-MTU range, keys match case-insensitively like every other [Tunnel] key,
// the pair records whether it was given so an explicit value is distinguishable
// from the unset default, and values outside 68..65535 are refused by name at
// the line that carried them.
func TestConfTunnelESPOuterMTU(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		wantMTU int
		wantSet bool
		wantErr []string
	}{
		{
			name:    "client override loads",
			conf:    qkdClientHead + "[Tunnel]\nDataPlane = esp\nesp_outer_mtu = 1500\n",
			load:    clientLoad,
			wantMTU: 1500,
			wantSet: true,
		},
		{
			name:    "server override loads",
			conf:    qkdServerHead + "[Tunnel]\nDataPlane = esp\nesp_outer_mtu = 1400\n",
			load:    serverLoad,
			wantMTU: 1400,
			wantSet: true,
		},
		{
			name:    "lower bound loads",
			conf:    qkdClientHead + "[Tunnel]\nesp_outer_mtu = 68\n",
			load:    clientLoad,
			wantMTU: 68,
			wantSet: true,
		},
		{
			name:    "upper bound loads",
			conf:    qkdClientHead + "[Tunnel]\nesp_outer_mtu = 65535\n",
			load:    clientLoad,
			wantMTU: 65535,
			wantSet: true,
		},
		{
			name:    "key matches case-insensitively",
			conf:    qkdClientHead + "[Tunnel]\nESP_OUTER_MTU = 1404\n",
			load:    clientLoad,
			wantMTU: 1404,
			wantSet: true,
		},
		{
			name:    "absent leaves the pair unset",
			conf:    qkdClientHead + "[Tunnel]\nDataPlane = esp\n",
			load:    clientLoad,
			wantMTU: 0,
			wantSet: false,
		},
		{
			name:    "below the link minimum refused by name",
			conf:    qkdClientHead + "[Tunnel]\nesp_outer_mtu = 67\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "esp_outer_mtu must be 68..65535", "got 67"},
		},
		{
			name:    "above the record ceiling refused by name",
			conf:    qkdServerHead + "[Tunnel]\nesp_outer_mtu = 65536\n",
			load:    serverLoad,
			wantErr: []string{"conf:", "esp_outer_mtu must be 68..65535", "got 65536"},
		},
		{
			name:    "non-integer value refused",
			conf:    qkdClientHead + "[Tunnel]\nesp_outer_mtu = banana\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "esp_outer_mtu"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "esp_outer_mtu.conf", tc.conf)
			v, err := tc.load(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			gotMTU, gotSet := tunnelESPOuterMTU(t, v)
			if gotMTU != tc.wantMTU || gotSet != tc.wantSet {
				t.Errorf("ESPOuterMTU/ESPOuterMTUSet = %d/%v, want %d/%v", gotMTU, gotSet, tc.wantMTU, tc.wantSet)
			}
		})
	}
}
