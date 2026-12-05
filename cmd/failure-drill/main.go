// Command failure-drill is the client side of the application failure
// drills (docs/failure-drills.md). It is started by
// tests/ops/failure_drills.py inside the disposable stand, asks it for faults
// over line-delimited JSON on stdin/stdout (internal/drill.StdioControl) and
// writes progress to stderr. Exit codes: 0 every expectation held, 3 one
// failed, 1 the run could not be completed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/AlexandrKhromov2005/vault-chat/internal/drill"
)

const exitExpectationFailed = 3

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "failure-drill:", err)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	flags := flag.NewFlagSet("failure-drill", flag.ContinueOnError)
	gateway := flags.String("gateway", "", "Gateway base URL, such as https://gateway:8080")
	stub := flags.String("fcm-stub", "", "control URL of the FCM stub, such as http://fcm-stub:8081")
	authMetrics := flags.String("auth-metrics", "", "Auth metrics URL, such as http://auth:9100/metrics")
	chatMetrics := flags.String("chat-metrics", "", "Chat metrics URL, such as http://chat:9100/metrics")
	only := flags.String("only", "", "comma-separated scenarios to run: "+strings.Join(drill.Names(), ", "))
	if err := flags.Parse(args); err != nil {
		return 2, err
	}
	if *gateway == "" || *stub == "" || *authMetrics == "" || *chatMetrics == "" || flags.NArg() > 0 {
		return 2, errors.New("usage: failure-drill -gateway URL -fcm-stub URL -auth-metrics URL -chat-metrics URL [-only NAME,...]")
	}
	var names []string
	if *only != "" {
		names = strings.Split(*only, ",")
	}
	control := drill.NewStdioControl(os.Stdin, os.Stdout)
	init, err := control.ReadInit()
	if err != nil {
		return 1, err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	runner, err := drill.NewRunner(drill.Config{
		GatewayURL: *gateway, StubURL: *stub, AuthMetricsURL: *authMetrics, ChatMetricsURL: *chatMetrics,
		Invitations: init.Invitations, Control: control, Logger: logger, Only: names,
	})
	if err != nil {
		return 1, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, runErr := runner.Run(ctx)
	report.Stand = init.Stand
	if err := control.Emit(map[string]any{"event": "report", "report": report, "error": errorText(runErr)}); err != nil {
		return 1, err
	}
	switch {
	case runErr != nil:
		return 1, runErr
	case !report.Passed:
		for _, s := range report.Scenarios {
			for _, c := range s.Checks {
				if !c.Passed {
					logger.Error("expectation failed", "scenario", s.Name, "check", c.Name, "detail", c.Detail)
				}
			}
			if s.Error != "" {
				logger.Error("scenario failed", "scenario", s.Name, "error", s.Error)
			}
		}
		return exitExpectationFailed, nil
	}
	return 0, nil
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
