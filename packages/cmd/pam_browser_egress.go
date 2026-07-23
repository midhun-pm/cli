package cmd

import (
	"context"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"

	"github.com/Infisical/infisical-merge/packages/pam/egress"
	"github.com/Infisical/infisical-merge/packages/util"
)

// pamBrowserEgressCmd runs the outbound proxy inside a PAM browser-isolation sandbox. It is an
// internal component (the kiosk browser points at it), not a user-facing command, so it is
// hidden from help output.
var pamBrowserEgressCmd = &cobra.Command{
	Use:                   "browser-egress",
	Short:                 "Run the browser isolation sandbox egress proxy (internal)",
	Hidden:                true,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		listen, err := cmd.Flags().GetString("listen")
		if err != nil {
			util.HandleError(err, "Unable to parse listen flag")
		}

		allowedRaw, err := cmd.Flags().GetString("allowed-hosts")
		if err != nil {
			util.HandleError(err, "Unable to parse allowed-hosts flag")
		}

		allowedHosts := splitAndTrim(allowedRaw)

		srv, err := egress.New(egress.Config{
			ListenAddr:   listen,
			AllowedHosts: allowedHosts,
			// Local dev/default: dial destinations directly. Production wires a
			// gateway-backed upstream so egress is tunneled and DNS is resolved gateway-side.
			Upstream: &egress.DirectUpstream{},
		})
		if err != nil {
			util.HandleError(err, "Failed to initialize egress proxy")
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		log.Info().Str("listen", listen).Strs("allowedHosts", allowedHosts).Msg("Starting browser egress proxy")
		if err := srv.ListenAndServe(ctx); err != nil {
			util.HandleError(err, "Egress proxy exited with error")
		}
	},
}

// splitAndTrim splits a comma/whitespace/newline separated list into trimmed, non-empty items.
func splitAndTrim(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func init() {
	pamBrowserEgressCmd.Flags().String("listen", "127.0.0.1:3128", "Address the egress proxy listens on")
	pamBrowserEgressCmd.Flags().String("allowed-hosts", os.Getenv("EGRESS_ALLOWED_HOSTS"), "Comma-separated destination host allow-list (supports *.suffix wildcards)")

	pamCmd.AddCommand(pamBrowserEgressCmd)
}
