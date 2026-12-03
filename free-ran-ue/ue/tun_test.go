package ue

import (
	"os"
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

var testUeTunnelDeviceName = []struct {
	name             string
	tunnelDeviceName string
	ip               string
}{
	{
		name:             "test1",
		tunnelDeviceName: "ueTun0",
		ip:               "10.60.0.1",
	},
}

func TestUeTunnelDeviceName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Skipping test because it requires root privileges")
	}
	for _, test := range testUeTunnelDeviceName {
		t.Run(test.name, func(t *testing.T) {
			_, err := bringUpUeTunnelDevice(test.tunnelDeviceName, test.ip)
			if err != nil {
				t.Fatalf("Error bringing up tunnel device: %v", err)
			}
			defer func() {
				if err := bringDownUeTunnelDevice(test.tunnelDeviceName); err != nil {
					t.Fatalf("Error bringing down tunnel device: %v", err)
				}
			}()

			t.Logf("Tunnel device %s brought up", test.tunnelDeviceName)
			t.Logf("Tunnel device %s IP: %s", test.tunnelDeviceName, test.ip)
		})
	}
}

func TestTwoPduSessionTunnelConfiguration(t *testing.T) {
	ueLogger := logger.NewUeLogger("error", "", true)
	config := &model.UeConfig{Ue: model.UeIE{
		RanDataPlaneIp:    "10.0.2.3",
		LocalDataPlaneIp:  "10.0.2.2",
		RanDataPlanePort:  31414,
		RanDataPlanePort2: 31416,
		UeTunnelDevice:    "ueTun0",
		PduSession:        model.PduSessionIE{Snssai: model.SnssaiIE{Sst: "1", Sd: "010203"}},
		Nrdc:              model.NrdcIE{DcRanDataPlane: model.DcDataPlaneIE{Ip: "10.0.2.4", Port: 31414}},
	}}
	u := NewUe(config, &ueLogger)
	if u == nil || len(u.sessions) != 2 {
		t.Fatal("expected two PDU sessions")
	}
	for i, name := range []string{"ueTun0", "ueTun1"} {
		if u.sessions[i].ueTunnelDeviceName != name {
			t.Fatalf("session %d tunnel name: %s, want %s", i, u.sessions[i].ueTunnelDeviceName, name)
		}
	}
	for _, tc := range []struct {
		name string
		dc   bool
		id   uint8
		ip   string
		port int
	}{
		{"master-first", false, constant.PDU_SESSION_ID, "10.0.2.3", 31414},
		{"master-second", false, constant.PDU_SESSION_ID2, "10.0.2.3", 31416},
		{"dc-first", true, constant.PDU_SESSION_ID, "10.0.2.3", 31414},
		{"dc-second", true, constant.PDU_SESSION_ID2, "10.0.2.4", 31414},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u.nrdc.enable = tc.dc
			ip, port, _ := u.getRanDataPlaneAddress(tc.id)
			if ip != tc.ip || port != tc.port {
				t.Fatalf("got %s:%d, want %s:%d", ip, port, tc.ip, tc.port)
			}
		})
	}
}
