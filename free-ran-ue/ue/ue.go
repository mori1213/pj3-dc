package ue

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/songgao/water"
)

type authentication struct {
	supi string

	kAmf []uint8

	secCtx *message.SecCtx
}

type authenticationSubscription struct {
	authenticationMethod          models.Udr_DR_AuthMethod
	encPermanentKey               string
	encOpcKey                     string
	authenticationManagementField string
	sequenceNumber                string
}

type pduSession struct {
	dnn    string
	sNssai *models.Snssai
}

type pduSessionEstablishmentAccept struct {
	ueIp    string
	qosRule []uint8
	dnn     string
	sst     uint8
	sd      [3]uint8
}

type pduSessionState struct {
	id                 uint8
	ranDataPlaneConn   net.Conn
	ueTunnelDeviceName string
	ueTunnelDevice     *water.Interface
	readFromTun        chan []byte
	readFromRan        chan []byte
	pduSessionEstablishmentAccept
}

type dcRanDataPlane struct {
	ip   string
	port int
}

type nrdc struct {
	enable bool
	dcRanDataPlane
	dcLocalDataPlaneIp   string
	dcLocalDataPlanePort int
	specifiedFlow        []string
	rwLock               sync.RWMutex
}

type Ue struct {
	ranControlPlaneIp string
	ranDataPlaneIp    string
	localDataPlaneIp  string

	ranControlPlanePort int
	ranDataPlanePort    int
	ranDataPlanePort2   int

	ranControlPlaneConn net.Conn
	dcRanDataPlaneConn  net.Conn

	mcc  string
	mnc  string
	msin string

	authentication

	accessType models.AccessType
	authenticationSubscription

	pduSession

	nrdc

	ignoreSetupTunnel bool
	pduSessionState
	sessions      []*pduSessionState
	stopDataPlane context.CancelFunc

	*logger.UeLogger
}

func NewUe(config *model.UeConfig, logger *logger.UeLogger) *Ue {
	supi := config.Ue.PlmnId.Mcc + config.Ue.PlmnId.Mnc + config.Ue.Msin

	var integrityAlgorithm ie.AlgIntegrity
	if config.Ue.IntegrityAlgorithm.Nia0 {
		integrityAlgorithm = message.AlgIntegrity128NIA0
	} else if config.Ue.IntegrityAlgorithm.Nia1 {
		integrityAlgorithm = message.AlgIntegrity128NIA1
	} else if config.Ue.IntegrityAlgorithm.Nia2 {
		integrityAlgorithm = message.AlgIntegrity128NIA2
	} else if config.Ue.IntegrityAlgorithm.Nia3 {
		integrityAlgorithm = message.AlgIntegrity128NIA3
	}

	var cipheringAlgorithm ie.AlgCiphering
	if config.Ue.CipheringAlgorithm.Nea0 {
		cipheringAlgorithm = message.AlgCiphering128NEA0
	} else if config.Ue.CipheringAlgorithm.Nea1 {
		cipheringAlgorithm = message.AlgCiphering128NEA1
	} else if config.Ue.CipheringAlgorithm.Nea2 {
		cipheringAlgorithm = message.AlgCiphering128NEA2
	} else if config.Ue.CipheringAlgorithm.Nea3 {
		cipheringAlgorithm = message.AlgCiphering128NEA3
	}

	bearer := message.OnlyOneBearer
	switch models.AccessType(config.Ue.AccessType) {
	case models.AccessType_3_GPP_ACCESS:
		bearer = message.Bearer3GPP
	case models.AccessType_NON_3_GPP_ACCESS:
		bearer = message.BearerNon3GPP
	}

	sstInt, err := strconv.Atoi(config.Ue.PduSession.Snssai.Sst)
	if err != nil {
		logger.CfgLog.Errorf("Error converting sst to int: %v", err)
	}

	u := &Ue{
		ranControlPlaneIp: config.Ue.RanControlPlaneIp,
		ranDataPlaneIp:    config.Ue.RanDataPlaneIp,
		localDataPlaneIp:  config.Ue.LocalDataPlaneIp,

		ranControlPlanePort: config.Ue.RanControlPlanePort,
		ranDataPlanePort:    config.Ue.RanDataPlanePort,
		ranDataPlanePort2:   config.Ue.RanDataPlanePort2,

		mcc:  config.Ue.PlmnId.Mcc,
		mnc:  config.Ue.PlmnId.Mnc,
		msin: config.Ue.Msin,

		authentication: authentication{
			supi: supi,

			secCtx: &message.SecCtx{
				Side:          message.UESide,
				Bearer:        bearer,
				UplinkCount:   &message.Count{},
				DownlinkCount: &message.Count{},
				CipheringAlg:  cipheringAlgorithm,
				IntegrityAlg:  integrityAlgorithm,
			},
		},

		accessType: models.AccessType(config.Ue.AccessType),
		authenticationSubscription: authenticationSubscription{
			authenticationMethod:          models.Udr_DR_AuthMethod_5_G_AKA,
			encPermanentKey:               config.Ue.AuthenticationSubscription.EncPermanentKey,
			encOpcKey:                     config.Ue.AuthenticationSubscription.EncOpcKey,
			authenticationManagementField: config.Ue.AuthenticationSubscription.AuthenticationManagementField,
			sequenceNumber:                config.Ue.AuthenticationSubscription.SequenceNumber,
		},

		pduSession: pduSession{
			dnn: config.Ue.PduSession.Dnn,
			sNssai: &models.Snssai{
				Sst: int32(sstInt),
				Sd:  config.Ue.PduSession.Snssai.Sd,
			},
		},

		nrdc: nrdc{
			enable: config.Ue.Nrdc.Enable,
			dcRanDataPlane: dcRanDataPlane{
				ip:   config.Ue.Nrdc.DcRanDataPlane.Ip,
				port: config.Ue.Nrdc.DcRanDataPlane.Port,
			},
			dcLocalDataPlaneIp:   config.Ue.Nrdc.DcLocalDataPlaneIp,
			dcLocalDataPlanePort: config.Ue.RanControlPlanePort,
			specifiedFlow:        make([]string, 0),
			rwLock:               sync.RWMutex{},
		},

		pduSessionState: pduSessionState{
			id:                 constant.PDU_SESSION_ID,
			ueTunnelDeviceName: config.Ue.UeTunnelDevice,
		},
		ignoreSetupTunnel: config.Ue.IgnoreSetupTunnel,

		UeLogger: logger,
	}
	u.sessions = []*pduSessionState{&u.pduSessionState}
	if u.ranDataPlanePort2 != 0 {
		// cmd.updateUeConfig reserves consecutive tunnel indices for each UE.
		baseName := strings.TrimRight(u.ueTunnelDeviceName, "0123456789")
		index, err := strconv.Atoi(strings.TrimPrefix(u.ueTunnelDeviceName, baseName))
		if err != nil {
			logger.CfgLog.Errorf("Error reading UE tunnel device index: %v", err)
			return nil
		}
		u.sessions = append(u.sessions, &pduSessionState{
			id:                 constant.PDU_SESSION_ID2,
			ueTunnelDeviceName: fmt.Sprintf("%s%d", baseName, index+1),
		})
	}
	return u
}

func (u *Ue) Start(ctx context.Context, wg *sync.WaitGroup) error {
	u.UeLog.Infof("Starting UE: imsi-%s", u.supi)

	if err := u.connectToRanControlPlane(); err != nil {
		u.UeLog.Errorf("Error connecting to RAN: %v", err)
		return err
	}

	if err := u.processUeRegistration(); err != nil {
		u.UeLog.Errorf("Error processing UE registration: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	dataPlaneCtx, cancel := context.WithCancel(ctx)
	u.stopDataPlane = cancel
	started := false
	defer func() {
		if !started {
			cancel()
			u.closeDataPlane()
			if err := u.ranControlPlaneConn.Close(); err != nil {
				u.RanLog.Errorf("Error closing RAN connection: %v", err)
			}
		}
	}()

	for _, session := range u.sessions {
		if err := u.processPduSessionEstablishment(session); err != nil {
			return err
		}
	}
	for _, session := range u.sessions {
		if err := u.connectToRanDataPlane(session); err != nil {
			return err
		}
		if err := u.setupTunnelDevice(dataPlaneCtx, session); err != nil {
			return err
		}
		wg.Add(1)
		go u.handleDataPlane(dataPlaneCtx, wg, session)
	}

	// wait for RAN message
	wg.Add(1)
	go u.waitForRanMessage(ctx, wg)
	started = true

	u.UeLog.Infoln("UE started")
	return nil
}

func (u *Ue) Stop() {
	u.UeLog.Infof("Stopping UE: imsi-%s", u.supi)

	if err := u.processUeDeregistration(); err != nil {
		u.UeLog.Errorf("Error processing UE deregistration: %v", err)
	}

	u.stopDataPlane()
	u.closeDataPlane()

	if err := u.ranControlPlaneConn.Close(); err != nil {
		u.UeLog.Errorf("Error closing RAN connection: %v", err)
	}

	u.UeLog.Infoln("UE stopped")
}

func (u *Ue) connectToRanControlPlane() error {
	u.RanLog.Infoln("Connecting to RAN control plane")

	u.RanLog.Tracef("RAN control plane address: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)

	conn, err := util.TcpDialWithOptionalLocalAddress(u.ranControlPlaneIp, u.ranControlPlanePort, "")
	if err != nil {
		return err
	}

	u.RanLog.Debugln("Dial TCP to RAN control plane success")

	u.ranControlPlaneConn = conn

	u.RanLog.Infof("Connected to RAN control plane: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)
	return nil
}

func (u *Ue) getRanDataPlaneAddress(sessionId uint8) (string, int, string) {
	if sessionId == constant.PDU_SESSION_ID2 {
		if u.isNrdcEnabled() {
			return u.dcRanDataPlane.ip, u.dcRanDataPlane.port, u.dcLocalDataPlaneIp
		}
		return u.ranDataPlaneIp, u.ranDataPlanePort2, u.localDataPlaneIp
	}
	return u.ranDataPlaneIp, u.ranDataPlanePort, u.localDataPlaneIp
}

func (u *Ue) connectToRanDataPlane(session *pduSessionState) error {
	u.RanLog.Infoln("Connecting to RAN data plane")

	ip, port, localIp := u.getRanDataPlaneAddress(session.id)
	u.RanLog.Tracef("PDU session %d RAN data plane address: %s:%d", session.id, ip, port)
	conn, err := util.UdpDialWithOptionalLocalAddress(ip, port, localIp)
	if err != nil {
		return err
	}
	session.ranDataPlaneConn = conn
	u.RanLog.Debugln("Dial UDP to RAN data plane success")

	initialPacket := constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi
	if len(u.sessions) == 2 {
		initialPacket += fmt.Sprintf(" %d", session.id)
	}
	_, err = session.ranDataPlaneConn.Write([]byte(initialPacket))
	if err != nil {
		return fmt.Errorf("error send initial packet: %+v", err)
	}
	u.RanLog.Debugln("Sent initial packet to RAN data plane UDP server")

	if len(u.sessions) == 1 && u.isNrdcEnabled() {
		conn, err := util.UdpDialWithOptionalLocalAddress(u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port, u.nrdc.dcLocalDataPlaneIp)
		if err != nil {
			return err
		}
		u.dcRanDataPlaneConn = conn
		u.RanLog.Debugln("Dial UDP to DC RAN data plane success")

		_, err = u.dcRanDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
		if err != nil {
			return fmt.Errorf("error send initial packet: %+v", err)
		}
		u.RanLog.Debugln("Sent initial packet to DC RAN data plane UDP server")
	}

	u.RanLog.Infof("PDU session %d connected to RAN data plane: %s:%d", session.id, ip, port)
	return nil
}

func (u *Ue) processUeRegistration() error {
	u.RanLog.Infoln("Processing UE Registration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	ueSecurityCapability := buildUeSecurityCapability(u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	u.NasLog.Tracef("UE security capability: %+v", ueSecurityCapability)

	// send ue registration request
	registrationRequest, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Get UE %s registration request: %+v", u.supi, registrationRequest)

	n, err := u.ranControlPlaneConn.Write(registrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE %s registration request", n, u.supi)
	u.NasLog.Debugln("Send UE registration request")

	// receive nas authentication request
	nasAuthenticationRequestRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasAuthenticationRequestRaw)
	if err != nil {
		return fmt.Errorf("error read nas authentication request: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Authentication Request from RAN", n)

	nasPdu, err := nasDecode(u, nasAuthenticationRequestRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas authentication request: %+v", err)
	}
	authenticationRequest, ok := nasPdu.(*message.AuthReq)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected authenticatoin request", nasPdu)
	}
	u.NasLog.Tracef("NAS authentication request: %+v", authenticationRequest)
	u.NasLog.Debugln("Receive NAS Authentication Request from RAN")

	// calculate for RES* and send nas authentication response
	rand, autn := authenticationRequest.AuthParamRAND5GAuthChlg.Rand, authenticationRequest.AuthParamAUTN5GAuthChlg.Autn

	mcc := u.mcc
	if len(mcc) == 2 {
		mcc = "0" + mcc
	}
	mnc := u.mnc
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	snName := fmt.Sprintf("5G:mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)

	kAmf, kenc, kint, resStar, newSqn, err := deriveResStarAndSetKey(fmt.Sprintf("supi-%s", u.supi), u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg, u.authenticationSubscription.sequenceNumber, u.authenticationSubscription.authenticationManagementField, u.authenticationSubscription.encPermanentKey, u.authenticationSubscription.encOpcKey, rand, autn, snName)
	if err != nil {
		return fmt.Errorf("error derive res star and set key: %+v", err)
	} else {
		u.kAmf = kAmf
		copy(u.secCtx.KnasEnc[:], kenc[16:32])
		copy(u.secCtx.KnasInt[:], kint[16:32])
		u.authenticationSubscription.sequenceNumber = newSqn

		u.NasLog.Tracef("RES*: %+v", resStar)
		u.NasLog.Tracef("kAMF: %+v", kAmf)
		u.NasLog.Tracef("kNAS_ENC: %+v", kenc)
		u.NasLog.Tracef("kNAS_INT: %+v", kint)
		u.NasLog.Tracef("New SQN: %s", newSqn)
	}

	authenticationResponse, err := getAuthenticationResponse(resStar)
	if err != nil {
		return fmt.Errorf("error get authentication response: %+v", err)
	}
	u.NasLog.Tracef("Authentication response: %+v", authenticationResponse)

	n, err = u.ranControlPlaneConn.Write(authenticationResponse)
	if err != nil {
		return fmt.Errorf("error send authentication response: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of Authentication Response to RAN", n)
	u.NasLog.Debugln("Send Authentication Response to RAN")

	// receive nas security mode command message
	nasSecurityCommandRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasSecurityCommandRaw)
	if err != nil {
		return fmt.Errorf("error read nas security command: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Security Mode Command from RAN", n)

	nasPdu, err = nasDecode(u, nasSecurityCommandRaw[:n])
	if err != nil {
		return fmt.Errorf("error get nas pdu: %+v", err)
	}
	securityModeCommand, ok := nasPdu.(*message.SecModeCmd)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected security mode command", nasPdu)
	}
	u.NasLog.Tracef("NAS security mode command: %+v", securityModeCommand)
	u.NasLog.Debugln("Receive NAS Security Mode Command from RAN")

	u.secCtx.CipheringAlg = securityModeCommand.SelectedNASSecAlgos.CipheringAlgo
	u.secCtx.IntegrityAlg = securityModeCommand.SelectedNASSecAlgos.MsgIntAlgo

	kenc, kint, errAlg := deriveAlgorithmKey(u.kAmf, u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	if errAlg != nil {
		return fmt.Errorf("error deriving algorithm key: %v", errAlg)
	}
	copy(u.secCtx.KnasEnc[:], kenc[16:32])
	copy(u.secCtx.KnasInt[:], kint[16:32])

	// send nas security mode complete message
	registrationRequestWith5Gmm, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, u.get5GmmCapability(), nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request with 5GMM: %+v", err)
	}
	u.NasLog.Tracef("Registration request with 5GMM: %+v", registrationRequestWith5Gmm)

	nasSecurityModeCompleteMessage := getNasSecurityModeCompleteMessage(registrationRequestWith5Gmm)
	u.NasLog.Tracef("NAS security mode complete message: %+v", nasSecurityModeCompleteMessage)

	encodedNasSecurityModeCompleteMessage, err := nasEncode(nasSecurityModeCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx)
	if err != nil {
		return fmt.Errorf("error encode nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS security mode complete message: %+v", encodedNasSecurityModeCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasSecurityModeCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Security Mode Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Security Mode Complete Message to RAN")

	// receive nas registration accept
	nasRegistrationAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasRegistrationAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read nas registration accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Registration Accept from RAN", n)

	nasPdu, err = nasDecode(u, nasRegistrationAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas registration accept: %+v", err)
	}
	registrationAccept, ok := nasPdu.(*message.RegAccept)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected registration accept", nasPdu)
	}
	u.NasLog.Tracef("NAS registration accept: %+v", registrationAccept)
	u.NasLog.Debugln("Receive NAS Registration Accept from RAN")

	// send nas registration complete message to RAN
	nasRegistrationCompleteMessage := getNasRegistrationCompleteMessage()
	u.NasLog.Tracef("NAS registration complete message: %+v", nasRegistrationCompleteMessage)

	encodedNasRegistrationCompleteMessage, err := nasEncode(nasRegistrationCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS registration complete message: %+v", encodedNasRegistrationCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasRegistrationCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Registration Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Registration Complete Message to RAN")

	// receive nas configuration update command
	nasConfigurationUpdateCommandRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasConfigurationUpdateCommandRaw)
	if err != nil {
		return fmt.Errorf("error read nas configuration update command: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS Configuration Update Command from RAN", n)

	nasPdu, err = nasDecode(u, nasConfigurationUpdateCommandRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas configuration update command: %+v", err)
	}
	configurationUpdateCommand, ok := nasPdu.(*message.CfgUpdateCmd)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected configuration update command", nasPdu)
	}
	u.NasLog.Tracef("NAS configuration update command: %+v", configurationUpdateCommand)
	u.NasLog.Debugln("Receive NAS Configuration Update Command from RAN")

	u.RanLog.Infoln("UE Registration finished")
	return nil
}

func (u *Ue) processPduSessionEstablishment(session *pduSessionState) error {
	u.PduLog.Infoln("Processing PDU session establishment")

	// send pdu session establishment request
	pduSessionEstablishmentRequest, err := getPduSessionEstablishmentRequest(session.id)
	if err != nil {
		return fmt.Errorf("error get pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("PDU session establishment request: %+v", pduSessionEstablishmentRequest)

	ulNasTransportPduSessionEstablishmentRequest := getUlNasTransportMessage(pduSessionEstablishmentRequest, session.id, ie.ReqType_InitialReq, u.pduSession.dnn, u.pduSession.sNssai)
	u.NasLog.Tracef("UL NAS transport pdu session establishment request: %+v", ulNasTransportPduSessionEstablishmentRequest)

	encodedUlNasTransportPduSessionEstablishmentRequest, err := nasEncode(ulNasTransportPduSessionEstablishmentRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UL NAS transport pdu session establishment request: %+v", encodedUlNasTransportPduSessionEstablishmentRequest)

	n, err := u.ranControlPlaneConn.Write(encodedUlNasTransportPduSessionEstablishmentRequest)
	if err != nil {
		return fmt.Errorf("error send ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UL NAS transport pdu session establishment request to RAN", n)
	u.NasLog.Debugln("Send UL NAS transport pdu session establishment request to RAN")

	// receive pdu session establishment accept
	nasPduSessionEstablishmentAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(nasPduSessionEstablishmentAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read nas pdu session establishment accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of NAS PDU Session Establishment Accept from RAN", n)

	nasPdu, err := nasDecode(u, nasPduSessionEstablishmentAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode nas pdu session establishment accept: %+v", err)
	}
	dlNasTransport, ok := nasPdu.(*message.DLNASTransport)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected pdu session establishment accept", nasPdu)
	}
	u.NasLog.Tracef("NAS PDU Session Establishment Accept: %+v", dlNasTransport)
	u.NasLog.Debugln("Receive NAS PDU Session Establishment Accept from RAN")

	// store ue information
	if err := u.extractUeInformationFromNasPduSessionEstablishmentAccept(dlNasTransport, session); err != nil {
		return fmt.Errorf("error extract ue information from nas pdu session establishment accept: %+v", err)
	}

	u.PduLog.Infof("UE %s PDU session establishment complete", u.supi)
	return nil
}

func (u *Ue) processUeDeregistration() error {
	u.RanLog.Infoln("Processing UE deregistration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	// send ue deregistration request
	deregistrationRequest := getUeDeRegistrationRequest(ie.AccessType_3gpp, 0x00, ie.NASKeyNA, mobileIdentity5GS)
	u.NasLog.Tracef("Get UE deregistration request: %+v", deregistrationRequest)

	encodedDeregistrationRequest, err := nasEncode(deregistrationRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UE deregistration request: %+v", encodedDeregistrationRequest)

	n, err := u.ranControlPlaneConn.Write(encodedDeregistrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE deregistration request to RAN", n)
	u.NasLog.Debugln("Send UE deregistration request to RAN")

	// receive ue deregistration accept
	ueDeRegistrationAcceptRaw := make([]byte, 1024)
	n, err = u.ranControlPlaneConn.Read(ueDeRegistrationAcceptRaw)
	if err != nil {
		return fmt.Errorf("error read ue deregistration accept: %+v", err)
	}
	u.NasLog.Tracef("Received %d bytes of UE deregistration accept from RAN", n)

	nasPdu, err := nasDecode(u, ueDeRegistrationAcceptRaw[:n])
	if err != nil {
		return fmt.Errorf("error decode ue deregistration accept: %+v", err)
	}
	ueDeRegistrationAccept, ok := nasPdu.(*message.DeregAcceptUEOrig)
	if !ok {
		return fmt.Errorf("error nas pdu message type: %+v, expected pdu session establishment accept", nasPdu)
	}
	u.NasLog.Tracef("NAS UE deregistration accept: %+v", ueDeRegistrationAccept)
	u.NasLog.Debugln("Receive NAS UE deregistration accept from RAN")

	u.RanLog.Infoln("UE deregistration complete")
	return nil
}

func (u *Ue) extractUeInformationFromNasPduSessionEstablishmentAccept(dlNasTransport *message.DLNASTransport, session *pduSessionState) error {
	gsmMessage, err := getNasPduFromNasPduSessionEstablishmentAccept(dlNasTransport)
	if err != nil {
		return fmt.Errorf("error get nas pdu from nas pdu session establishment accept: %+v", err)
	}
	u.NasLog.Tracef("NAS message: %+v", gsmMessage)

	switch pduSessionEstablishmentAccept := gsmMessage.(type) {
	case *message.PDUSessEstAccept:
		if pduSessionEstablishmentAccept.PDUSessId != session.id {
			return fmt.Errorf("unexpected PDU session ID %d, expected %d", pduSessionEstablishmentAccept.PDUSessId, session.id)
		}
		if pduSessionEstablishmentAccept.PDUAddr != nil {
			pduAddress := pduSessionEstablishmentAccept.PDUAddr.IPv4
			session.pduSessionEstablishmentAccept.ueIp = fmt.Sprintf("%d.%d.%d.%d", pduAddress[0], pduAddress[1], pduAddress[2], pduAddress[3])
		}
		u.PduLog.Infof("PDU session UE IP: %s", session.pduSessionEstablishmentAccept.ueIp)

		if pduSessionEstablishmentAccept.AuthoQosRules != nil {
			qosRuleBytes, err := pduSessionEstablishmentAccept.AuthoQosRules.MarshalBinary()
			if err != nil {
				return fmt.Errorf("error marshal authorized qos rules: %+v", err)
			}
			session.pduSessionEstablishmentAccept.qosRule = qosRuleBytes
		}
		if len(u.sessions) == 1 {
			u.nrdc.specifiedFlow = append(u.nrdc.specifiedFlow, util.GetQosRule(session.pduSessionEstablishmentAccept.qosRule, u.UeLogger)...)
		}
		u.PduLog.Infof("PDU session QoS rule: %+v", u.nrdc.specifiedFlow)

		if pduSessionEstablishmentAccept.DNN != nil {
			session.pduSessionEstablishmentAccept.dnn = pduSessionEstablishmentAccept.DNN.Value
		}
		u.PduLog.Infof("PDU session DNN: %s", session.pduSessionEstablishmentAccept.dnn)

		if pduSessionEstablishmentAccept.SNSSAI != nil {
			session.pduSessionEstablishmentAccept.sst = pduSessionEstablishmentAccept.SNSSAI.SST
			if sd, err := hex.DecodeString(pduSessionEstablishmentAccept.SNSSAI.SD); err == nil {
				copy(session.pduSessionEstablishmentAccept.sd[:], sd)
			}
		}
		u.PduLog.Infof("PDU session SNSSAI, sst: %d, sd: %s", session.pduSessionEstablishmentAccept.sst, fmt.Sprintf("%x%x%x", session.pduSessionEstablishmentAccept.sd[0], session.pduSessionEstablishmentAccept.sd[1], session.pduSessionEstablishmentAccept.sd[2]))
	case *message.PDUSessRelCmd:
		return fmt.Errorf("not implemented: PDUSessionReleaseCommand")
	case *message.PDUSessEstRej:
		return fmt.Errorf("not implemented: PDUSessionEstablishmentReject")
	default:
		return fmt.Errorf("not implemented: %T", gsmMessage)
	}

	return nil
}

func (u *Ue) waitForRanMessage(ctx context.Context, wg *sync.WaitGroup) {
	u.RanLog.Infoln("Waiting for RAN message")

	buffer := make([]byte, 1024)
	for {
		if err := u.ranControlPlaneConn.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
			u.RanLog.Errorf("Error set read deadline: %+v", err)
			goto STOP_WAITING
		}
		select {
		case <-ctx.Done():
			if err := u.ranControlPlaneConn.SetReadDeadline(time.Time{}); err != nil {
				u.RanLog.Errorf("Error set read deadline: %+v", err)
			}
			goto STOP_WAITING
		default:
			n, err := u.ranControlPlaneConn.Read(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
					goto STOP_WAITING
				}
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}
				u.RanLog.Warnf("Error read from ran control plane: %+v", err)
			}

			switch string(buffer[:n]) {
			case constant.UE_TUNNEL_UPDATE:
				go u.updateDataPlane()
			default:
				u.RanLog.Warnf("Received unknown message from RAN: %+v", buffer[:n])
			}
		}
	}
STOP_WAITING:
	u.RanLog.Infoln("Stop waiting for RAN message")
	wg.Done()
}

func (u *Ue) setupTunnelDevice(ctx context.Context, session *pduSessionState) error {
	u.TunLog.Infoln("Setting up UE tunnel device")

	if u.ignoreSetupTunnel {
		u.TunLog.Warnln("Ignore tunnel device, skip setup")
		return nil
	}

	waterInterface, err := bringUpUeTunnelDevice(session.ueTunnelDeviceName, session.ueIp)
	if err != nil {
		return fmt.Errorf("error bring up ue tunnel device: %+v", err)
	}
	u.TunLog.Debugln("Bring up ue tunnel device success")

	session.ueTunnelDevice = waterInterface

	// go routine for read data from TUN
	session.readFromTun = make(chan []byte)
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := session.ueTunnelDevice.Read(buffer)
			if err != nil {
				u.TunLog.Errorf("Error read from ue tunnel device: %+v", err)
				return
			}
			version := buffer[0] >> 4
			if version == 6 {
				continue
			}

			tmp := make([]byte, n)
			copy(tmp, buffer[:n])
			select {
			case session.readFromTun <- tmp:
			case <-ctx.Done():
				return
			}
		}
	}()
	u.TunLog.Debugln("Read from TUN started")

	// go routing for read data from RAN
	session.readFromRan = make(chan []byte, 2)
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := session.ranDataPlaneConn.Read(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
					u.TunLog.Debugln("RAN data plane connection closed")
					return
				}
				u.RanLog.Errorf("Error read from ran data plane: %+v", err)
				return
			}

			tmp := make([]byte, n)
			copy(tmp, buffer[:n])
			select {
			case session.readFromRan <- tmp:
			case <-ctx.Done():
				return
			}
		}
	}()
	u.TunLog.Debugln("Read from RAN started")

	if len(u.sessions) == 1 && u.isNrdcEnabled() {
		go func() {
			buffer := make([]byte, 4096)
			for {
				n, err := u.dcRanDataPlaneConn.Read(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
						u.TunLog.Debugln("DC RAN data plane connection closed")
						return
					}
					u.RanLog.Errorf("Error read from dc ran data plane: %+v", err)
				}

				tmp := make([]byte, n)
				copy(tmp, buffer[:n])
				select {
				case session.readFromRan <- tmp:
				case <-ctx.Done():
					return
				}
			}
		}()
		u.TunLog.Debugln("Read from DC RAN data plane started")
	}

	u.TunLog.Infof("UE tunnel device setup as %s", session.ueTunnelDeviceName)
	return nil
}

// closeDataPlane also handles a partially established second session.
func (u *Ue) closeDataPlane() {
	for _, session := range u.sessions {
		if session.ranDataPlaneConn != nil {
			if err := session.ranDataPlaneConn.Close(); err != nil {
				u.RanLog.Errorf("Error closing PDU session %d connection: %v", session.id, err)
			}
		}
		if session.ueTunnelDevice != nil {
			if err := session.ueTunnelDevice.Close(); err != nil {
				u.TunLog.Errorf("Error closing tunnel device: %v", err)
			}
		}
	}
	if u.dcRanDataPlaneConn != nil {
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.RanLog.Errorf("Error closing DC RAN connection: %v", err)
		}
	}
}

func (u *Ue) handleDataPlane(ctx context.Context, wg *sync.WaitGroup, session *pduSessionState) {

	// forward data from TUN to RAN and RAN to TUN
	for {
		select {
		case <-ctx.Done():
			goto HANDLE_DATA_PLANE_FINISH
		case buffer := <-session.readFromTun:
			if len(u.sessions) == 2 || !u.isNrdcEnabled() {
				n, err := session.ranDataPlaneConn.Write(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						goto HANDLE_DATA_PLANE_FINISH
					}
					u.RanLog.Warnf("Error sent to ran data plane: %+v", err)
				}
				u.RanLog.Tracef("Sent %d bytes of data to RAN: %+v", n, buffer[:n])
			} else {
				if util.IsIpInSpecifiedFlow(buffer, u.nrdc.specifiedFlow) {
					n, err := u.dcRanDataPlaneConn.Write(buffer)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							goto HANDLE_DATA_PLANE_FINISH
						}
						u.RanLog.Warnf("Error sent to dc ran data plane: %+v", err)
					}
					u.RanLog.Tracef("Sent %d bytes of data to DC RAN: %+v", n, buffer[:n])
				} else {
					n, err := session.ranDataPlaneConn.Write(buffer)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							goto HANDLE_DATA_PLANE_FINISH
						}
						u.RanLog.Warnf("Error sent to ran data plane: %+v", err)
					}
					u.RanLog.Tracef("Sent %d bytes of data to RAN: %+v", n, buffer[:n])
				}
			}
		case buffer := <-session.readFromRan:
			n, err := session.ueTunnelDevice.Write(buffer)
			if err != nil {
				u.TunLog.Warnf("Error write to ue tunnel device: %+v", err)
			}
			u.TunLog.Tracef("Wrote %d bytes of data to TUN: %+v", n, buffer[:n])
		}
	}

HANDLE_DATA_PLANE_FINISH:
	wg.Done()
}

func (u *Ue) updateDataPlane() {
	if len(u.sessions) == 2 {
		u.TunLog.Warnln("Dynamic split-session NRDC is not used with two PDU sessions")
		return
	}
	u.TunLog.Infoln("Updating data plane")

	u.rwLock.Lock()
	defer u.rwLock.Unlock()

	if !u.nrdc.enable {
		conn, err := util.UdpDialWithOptionalLocalAddress(u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port, u.nrdc.dcLocalDataPlaneIp)
		if err != nil {
			u.TunLog.Errorf("Error connect to dc ran data plane: %+v", err)
			return
		}
		u.dcRanDataPlaneConn = conn

		_, err = u.dcRanDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
		if err != nil {
			u.TunLog.Errorf("Error send initial packet: %+v", err)
			return
		}
		u.RanLog.Debugln("Sent initial packet to DC RAN data plane UDP server")

		go func() {
			buffer := make([]byte, 4096)
			for {
				n, err := u.dcRanDataPlaneConn.Read(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
						u.TunLog.Debugln("DC RAN data plane connection closed")
						return
					}
					u.RanLog.Errorf("Error read from dc ran data plane: %+v", err)
				}

				tmp := make([]byte, n)
				copy(tmp, buffer[:n])
				u.readFromRan <- tmp
			}
		}()
		u.TunLog.Debugln("Read from DC RAN data plane started")

		u.nrdc.enable = true
		u.TunLog.Infoln("Data plane is updated to NRDC mode")
	} else {
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing DC RAN connection: %v", err)
		}

		u.nrdc.enable = false
		u.TunLog.Infoln("Data plane is updated to non-NRDC mode")
	}
}

func (u *Ue) GetRanDataPlaneConn() net.Conn {
	return u.ranDataPlaneConn
}

func (u *Ue) GetUeIp() string {
	return u.pduSessionEstablishmentAccept.ueIp
}

func (u *Ue) get5GmmCapability() *ie.Capability5GMM {
	return &ie.Capability5GMM{
		Length:   1,
		S1Mode:   true,
		HOAttach: true,
		LPP:      true,
	}
}

func (u *Ue) isNrdcEnabled() bool {
	u.rwLock.RLock()
	defer u.rwLock.RUnlock()

	return u.nrdc.enable
}
