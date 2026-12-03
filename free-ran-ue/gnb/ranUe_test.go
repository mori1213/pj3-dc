package gnb

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"

	"github.com/free5gc/nas/ie"
)

var testGetMobileIdentityIMSICases = []struct {
	name     string
	buffer   []byte
	expected string
}{
	{
		name:     "3-digit-mnc-939",
		buffer:   []byte{0x01, 0x02, 0x98, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1},
		expected: "imsi-208939000000001",
	},
	{
		name:     "2-digit-mnc-93",
		buffer:   []byte{0x01, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10},
		expected: "imsi-208930000000001",
	},
}

func TestGetMobileIdentityIMSI(t *testing.T) {
	for _, tc := range testGetMobileIdentityIMSICases {
		t.Run(tc.name, func(t *testing.T) {
			mobileIdentity5GS := new(ie.MobileId5GS)
			if err := mobileIdentity5GS.UnmarshalBinary(tc.buffer); err != nil {
				t.Fatalf("unexpected error unmarshaling mobile identity: %v", err)
			}

			r := &RanUe{mobileIdentity5GS: mobileIdentity5GS}

			if got := r.GetMobileIdentityIMSI(); got != tc.expected {
				t.Fatalf("unexpected IMSI: got %s, want %s", got, tc.expected)
			}
		})
	}
}

func TestParseGtpPacketPayloadOffset(t *testing.T) {
	for _, tc := range []struct {
		name           string
		flags          byte
		optionalHeader []byte
	}{
		{"no-optional-fields", 0x30, nil},
		{"sequence-number", 0x32, []byte{0, 1, 0, 0}},
		{"npdu-number", 0x31, []byte{0, 0, 1, 0}},
		{"sequence-and-npdu", 0x33, []byte{0, 1, 1, 0}},
		{"pdu-session-container", 0x34, []byte{0, 0, 0, 0x85, 1, 0x10, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte{0x45, 0, 0, 20}
			packet := []byte{tc.flags, 0xff, 0, 0, 0, 0, 0, 10}
			binary.BigEndian.PutUint16(packet[2:4], uint16(len(tc.optionalHeader)+len(payload)))
			packet = append(packet, tc.optionalHeader...)
			packet = append(packet, payload...)
			teid, data, err := parseGtpPacket(packet)
			if err != nil || teid != "0000000a" || !bytes.Equal(data, payload) {
				t.Fatalf("TEID=%s payload=%x error=%v", teid, data, err)
			}
		})
	}
}

// Both sessions belong to one IMSI, but must retain distinct TEIDs and UDP sockets.
func TestTwoPduSessionDataPlanes(t *testing.T) {
	gnbLogger := logger.NewGnbLogger("error", "", true)
	g := &Gnb{GnbLogger: &gnbLogger, gtpChannel: make(chan []byte, 2)}
	var clients []*net.UDPConn
	var sessions []*pduSession
	for i, id := range []int{constant.PDU_SESSION_ID, constant.PDU_SESSION_ID2} {
		server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()
		client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		session := &pduSession{
			ulTeid:          []byte{0, 0, 0, byte(i + 10)},
			dlTeid:          []byte{0, 0, 0, byte(i + 20)},
			dataPlaneServer: server,
		}
		key := fmt.Sprintf("imsi-208930000000001 %d", id)
		g.dlTeidToUe.Store(hex.EncodeToString(session.dlTeid), session)
		g.imsiTodlTeidAndUeType.Store(key, dlTeidAndUeType{dlTeid: session.dlTeid, ueType: constant.UE_TYPE_RAN})
		g.handleUeDataPlaneInitialPacket(client.LocalAddr().(*net.UDPAddr), key)
		clients = append(clients, client)
		sessions = append(sessions, session)
	}

	for i, session := range sessions {
		payload := []byte{0x45, byte(i), 0, 0}
		g.handleUeDataPlanePacket(clients[i].LocalAddr().(*net.UDPAddr), payload)
		select {
		case packet := <-g.gtpChannel:
			teid, data, err := parseGtpPacket(packet)
			if err != nil || teid != hex.EncodeToString(session.ulTeid) || !bytes.Equal(data, payload) {
				t.Fatalf("session %d uplink: TEID=%s payload=%x error=%v", i, teid, data, err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for uplink")
		}

		formatGtpPacketAndWriteToGtpChannel(session.dlTeid, payload, g.gtpChannel, &gnbLogger)
		forwardPacketToUe(<-g.gtpChannel, sessions[0].dataPlaneServer, &g.dlTeidToUe, &gnbLogger)
		if err := clients[i].SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 64)
		n, err := clients[i].Read(buffer)
		if err != nil || !bytes.Equal(buffer[:n], payload) {
			t.Fatalf("session %d downlink: payload=%x error=%v", i, buffer[:n], err)
		}
	}
}
