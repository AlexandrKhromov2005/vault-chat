package push

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/drill/fcmstub"
)

// stubFCM points the real FCM client at the failure drills' stub under
// Google's host names, the way the drill stand does with DNS and a drill CA.
// The stub must accept exactly what this client sends.
func stubFCM(t *testing.T) (*FCM, *fcmstub.Stub) {
	t.Helper()
	path, key := writeAccount(t, nil)
	f, err := NewFCM(readFile(t, path))
	require.NoError(t, err)
	stub := fcmstub.New(&key.PublicKey, "synthetic-project", "sender@synthetic-project.invalid")
	server := httptest.NewUnstartedServer(stub.API())
	certificate, roots := hostCertificate(t, fcmstub.TokenHost, fcmstub.MessagesHost)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	address := server.Listener.Addr().String()
	f.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}}
	return f, stub
}

func hostCertificate(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

const stubRoom = "0b8a4c6e-2f1d-4e3a-9b7c-5d6e7f8a9b0c"

func TestFCMStubAcceptsWhatTheClientSends(t *testing.T) {
	f, stub := stubFCM(t)
	ctx := context.Background()
	require.NoError(t, f.Send(ctx, Message{Token: "drill-bob:token", RoomID: stubRoom, TTL: 50 * time.Minute}))
	require.NoError(t, f.Send(ctx, Message{Token: "drill-bob:token", RoomID: stubRoom, TTL: time.Hour}))

	state := stub.State()
	require.Empty(t, state.Violations)
	require.Equal(t, 1, state.AccessTokens, "the signed assertion was accepted once and its token reused")
	require.Len(t, state.Records, 2)
	require.Equal(t, fcmstub.Accepted, state.Records[0].Outcome)
	require.Equal(t, "drill-bob:token", state.Records[0].Token)
	require.Equal(t, stubRoom, state.Records[0].RoomID)
	require.Equal(t, 3000, state.Records[0].TTLSeconds)
	require.Equal(t, 3600, state.Records[1].TTLSeconds)
}

func TestFCMStubOutageIsTemporary(t *testing.T) {
	f, stub := stubFCM(t)
	require.NoError(t, putMode(stub, fcmstub.Unavailable))
	err := f.Send(context.Background(), Message{Token: "drill-bob:token", RoomID: stubRoom, TTL: time.Hour})
	require.ErrorIs(t, err, ErrTemporary, "the consumer retries the signal")
	state := stub.State()
	require.Empty(t, state.Violations)
	require.Len(t, state.Records, 1)
	require.Equal(t, fcmstub.Refused, state.Records[0].Outcome)
}

func TestFCMStubLosesOneAnswer(t *testing.T) {
	f, stub := stubFCM(t)
	require.NoError(t, putMode(stub, fcmstub.LoseAnswer))
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := f.Send(ctx, Message{Token: "drill-bob:token", RoomID: stubRoom, TTL: time.Hour})
	require.ErrorIs(t, err, ErrTemporary, "an answer that never comes is retried")
	require.NoError(t, f.Send(context.Background(), Message{Token: "drill-bob:token", RoomID: stubRoom, TTL: time.Hour}))

	state := stub.State()
	require.Empty(t, state.Violations)
	require.Len(t, state.Records, 2)
	require.Equal(t, fcmstub.AnswerLost, state.Records[0].Outcome, "the provider took the first message")
	require.Equal(t, fcmstub.Accepted, state.Records[1].Outcome, "only one answer is lost")
	require.Equal(t, fcmstub.Accept, state.Mode)
}

func putMode(stub *fcmstub.Stub, mode string) error {
	request := httptest.NewRequest(http.MethodPut, "/mode?mode="+mode, nil)
	response := httptest.NewRecorder()
	stub.Control().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		return fmt.Errorf("mode %s answered %d", mode, response.Code)
	}
	return nil
}
