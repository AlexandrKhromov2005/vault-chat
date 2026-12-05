// Command fcm-stub is the fake Google token endpoint and FCM API of the push
// failure drills (internal/drill/fcmstub, docs/failure-drills.md). It serves
// the API over TLS with a drill certificate for the real host names and the
// drill's control API over plain HTTP on a network only the drill client
// joins. It is never part of a deployment.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/drill/fcmstub"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fcm-stub:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("fcm-stub", flag.ContinueOnError)
	listen := flags.String("listen", ":443", "address of the token endpoint and FCM API (TLS)")
	control := flags.String("control", ":8081", "address of the drill's control API (plain HTTP)")
	cert := flags.String("cert", "", "PEM certificate chain for "+fcmstub.TokenHost+" and "+fcmstub.MessagesHost)
	key := flags.String("key", "", "PEM private key of -cert")
	publicKey := flags.String("public-key", "", "PEM public key of the service account")
	project := flags.String("project", "", "Firebase project id of the service account")
	email := flags.String("email", "", "client_email of the service account")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *cert == "" || *key == "" || *publicKey == "" || *project == "" || *email == "" || flags.NArg() > 0 {
		return errors.New("usage: fcm-stub -cert FILE -key FILE -public-key FILE -project ID -email ADDRESS [-listen ADDR] [-control ADDR]")
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return fmt.Errorf("load certificate: %w", err)
	}
	account, err := loadPublicKey(*publicKey)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	stub := fcmstub.New(account, *project, *email)
	api := &http.Server{Addr: *listen, Handler: stub.API(), ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}
	drill := &http.Server{Addr: *control, Handler: stub.Control(), ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 2)
	go func() { failed <- api.ListenAndServeTLS("", "") }()
	go func() { failed <- drill.ListenAndServe() }()
	logger.Info("fcm stub listening", "api", *listen, "control", *control)
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = api.Shutdown(shutdown)
	_ = drill.Shutdown(shutdown)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func loadPublicKey(name string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA")
	}
	return key, nil
}
