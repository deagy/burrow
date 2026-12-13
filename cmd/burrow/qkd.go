package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/etsi"
)

// qkd.go holds the flag-side QKD surface for the session path: the --qkd-*
// flags on dial, serve, and up, their reconciliation with the [Tunnel] QKD
// conf keys, the start-up validation that refuses an impossible posture
// before any socket opens, and the daemon's server-options build that hands
// the live consumption seam in internal/runner its KME adapter, fetch bounds,
// and consumed-ID backing file. The conf parser (internal/conf) fills the
// same conf.QKD fields these flags write, so the conf path and the flag path
// converge on one shape.
//
// Provenance: the owner's ruling of 2026-12-09 — QKD mode defaults off, the
// failure mode defaults fail-closed, degrade is only an explicit named conf
// value, and no wire byte changes with these flags.

// qkdFlagOptions holds the up command's QKD flags. up is the only command
// where a QKD flag and its [Tunnel] conf key can coexist, so the flags are
// reconciled against the loaded conf rather than written straight through.
type qkdFlagOptions struct {
	file       string
	fileSet    bool
	api        string
	apiSet     bool
	channel    string
	channelSet bool
}

// validateQKDFlags refuses an impossible QKD posture on the flag path before
// any socket opens: the mode is refused on the wrong side, a credential is
// refused without its source, and a listening-side source is refused without
// --daemon (a one-shot serve has no peer to fetch a key for). An unset source
// reads as off, the ruled default.
func validateQKDFlags(mode string, qkd *conf.QKD, auth, daemon bool) error {
	source := qkd.Source
	if source == "" {
		source = conf.QKDSourceOff
	}
	switch source {
	case conf.QKDSourceOff:
		// A credential with the mode off has no effect; the intake is
		// fail-closed, so the inert combination is refused by name rather
		// than accepted silently.
		if qkd.File != "" || qkd.API != "" || qkd.Channel != "" {
			return fmt.Errorf("burrow: QKD source is off but a QKD credential is set; drop the credential or set QKDSource (file, api, or channel)")
		}
		return nil
	case conf.QKDSourceFile:
		if mode != "dial" {
			return fmt.Errorf("burrow: --qkd-file is a connecting-side source; serve fetches the key by ID (--qkd-api or --qkd-channel)")
		}
		if !auth {
			return fmt.Errorf("burrow: --qkd-file requires an authenticated session")
		}
		if qkd.File == "" {
			return fmt.Errorf("burrow: --qkd-file requires a path to the key material")
		}
		return nil
	case conf.QKDSourceAPI, conf.QKDSourceChannel:
		if mode != "serve" {
			return fmt.Errorf("burrow: --qkd-api and --qkd-channel are listening-side sources; dial mints its key from a file (--qkd-file)")
		}
		if !daemon {
			return fmt.Errorf("burrow: --qkd-api and --qkd-channel require --daemon")
		}
		if source == conf.QKDSourceAPI && qkd.API == "" {
			return fmt.Errorf("burrow: --qkd-api requires the KME endpoint URL")
		}
		if source == conf.QKDSourceChannel && qkd.Channel == "" {
			return fmt.Errorf("burrow: --qkd-channel requires the key channel name")
		}
		return nil
	default:
		return fmt.Errorf("burrow: QKD source must be off, file, api, or channel, got %q", source)
	}
}

// resolveUpClientQKD reconciles up's --qkd-file with the conf's [Tunnel] QKD
// keys on the equal-or-fatal rule the house already applies to --reconnect:
// flag-only adopts the flag, conf-only keeps the conf, both set must agree,
// and a disagreement is fatal rather than silently won by either side.
func resolveUpClientQKD(path string, qkd *conf.QKD, file string, set bool) error {
	if !set {
		return nil
	}
	switch qkd.Source {
	case "", conf.QKDSourceOff:
		if qkd.SourceSet {
			return fmt.Errorf("burrow: --qkd-file (%s) disagrees with [Tunnel] QKDSource = off in %s", file, path)
		}
		qkd.Source = conf.QKDSourceFile
		qkd.File = file
		qkd.SourceSet = true
		qkd.FileSet = true
		return nil
	case conf.QKDSourceFile:
		if qkd.File != file {
			return fmt.Errorf("burrow: --qkd-file (%s) disagrees with [Tunnel] QKDFile (%s) in %s", file, qkd.File, path)
		}
		return nil
	default:
		return fmt.Errorf("burrow: [Tunnel] QKDSource = %s in %s is a listening-side source; the up client role mints its key from a file", qkd.Source, path)
	}
}

// resolveUpServerQKD reconciles up's --qkd-api/--qkd-channel with the conf's
// [Tunnel] QKD keys on the same equal-or-fatal rule. The two flags are
// mutually exclusive: one conf source names one fetch route.
func resolveUpServerQKD(path string, qkd *conf.QKD, api, channel string, apiSet, channelSet bool) error {
	if apiSet && channelSet {
		return fmt.Errorf("burrow: --qkd-api and --qkd-channel are mutually exclusive")
	}
	if !apiSet && !channelSet {
		return nil
	}
	switch qkd.Source {
	case "", conf.QKDSourceOff:
		if qkd.SourceSet {
			return fmt.Errorf("burrow: --qkd-api and --qkd-channel disagree with [Tunnel] QKDSource = off in %s", path)
		}
		if apiSet {
			qkd.Source = conf.QKDSourceAPI
			qkd.API = api
			qkd.APISet = true
		} else {
			qkd.Source = conf.QKDSourceChannel
			qkd.Channel = channel
			qkd.ChannelSet = true
		}
		qkd.SourceSet = true
		return nil
	case conf.QKDSourceAPI:
		if channelSet {
			return fmt.Errorf("burrow: --qkd-channel disagrees with [Tunnel] QKDSource = api in %s", path)
		}
		if apiSet && qkd.API != api {
			return fmt.Errorf("burrow: --qkd-api (%s) disagrees with [Tunnel] QKDAPI (%s) in %s", api, qkd.API, path)
		}
		return nil
	case conf.QKDSourceChannel:
		if apiSet {
			return fmt.Errorf("burrow: --qkd-api disagrees with [Tunnel] QKDSource = channel in %s", path)
		}
		if channelSet && qkd.Channel != channel {
			return fmt.Errorf("burrow: --qkd-channel (%s) disagrees with [Tunnel] QKDChannel (%s) in %s", channel, qkd.Channel, path)
		}
		return nil
	default:
		return fmt.Errorf("burrow: [Tunnel] QKDSource = %s in %s is a connecting-side source; the up server role fetches the key by ID (api or channel)", qkd.Source, path)
	}
}

// reportQKDPosture prints the offline QKD posture of a conf: the source mode,
// the credential's presence (never its contents), the bounded knobs, and the
// failure mode. The endpoint is rendered but NOT probed — check runs offline,
// so an api source states the endpoint it would fetch from without contacting
// it. A file credential that is absent is flagged by name; the flag is a
// report row, not an exit class (the check exit classes name identity
// answers).
func reportQKDPosture(path string, qkd *conf.QKD, stdout io.Writer) error {
	source := qkd.Source
	if source == "" {
		source = conf.QKDSourceOff
	}
	switch source {
	case conf.QKDSourceOff:
		// The mode is off: one plain line, and the bounded knobs stay at
		// their defaults (a conf cannot set them with the mode off).
		if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: qkd_source=off\n", path); err != nil {
			return err
		}
		return nil
	case conf.QKDSourceFile:
		state := "present"
		if _, serr := os.Stat(qkd.File); serr != nil {
			state = "missing"
		}
		if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: qkd_source=file qkd_file=%s state=%s\n", path, qkd.File, state); err != nil {
			return err
		}
	case conf.QKDSourceAPI:
		if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: qkd_source=api qkd_api=%s state=not-probed\n", path, qkd.API); err != nil {
			return err
		}
	case conf.QKDSourceChannel:
		if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: qkd_source=channel qkd_channel=%s\n", path, qkd.Channel); err != nil {
			return err
		}
	default:
		return fmt.Errorf("burrow: check conf %s: unknown QKD source %q", path, source)
	}
	if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: qkd_fail_mode=%s qkd_poll_interval=%s qkd_fetch_deadline=%s\n",
		path, qkd.FailMode, qkd.PollInterval, qkd.FetchDeadline); err != nil {
		return err
	}
	return nil
}

// qkdServerPeerSAE names the secure application entity whose keys this daemon
// fetches from its key management entity. The conf surface has no SAE key yet,
// so the name is a documented constant: it must match the entity the KME's
// dec_keys route serves keys for.
const qkdServerPeerSAE = "burrow-peer"

// buildQKDServerOptions reconciles the daemon's QKD source into the runner's
// server options: api mode fetches a client-minted key by ID from the KME
// endpoint, under the conf's bounded fetch deadline and poll interval, with a
// file-backed consumed-ID store beside the daemon's own state files. Any other
// listening-side source is refused by name at start-up — the channel route has
// no fetch adapter yet. An unset source reads as off, the ruled default, and
// hands the runner nil (the plain posture).
func buildQKDServerOptions(qkd *conf.QKD, statusSocket, evidenceFile, serverKeyFile string) (*runner.QKDServerOptions, error) {
	if qkd == nil || qkd.Source == "" || qkd.Source == conf.QKDSourceOff {
		return nil, nil
	}
	if qkd.Source != conf.QKDSourceAPI {
		return nil, fmt.Errorf("burrow: QKD source %q has no daemon fetch route; the daemon fetches a client-minted key by ID from a KME endpoint (api)", qkd.Source)
	}
	kme, err := etsi.New(etsi.Config{BaseURL: qkd.API, PeerSAE: qkdServerPeerSAE})
	if err != nil {
		return nil, fmt.Errorf("burrow: QKD KME endpoint %s: %w", qkd.API, err)
	}
	return &runner.QKDServerOptions{
		Endpoint:       qkd.API,
		FailMode:       qkd.FailMode,
		FetchDeadline:  qkd.FetchDeadline,
		PollInterval:   qkd.PollInterval,
		ConsumedIDFile: qkdConsumedIDPath(statusSocket, evidenceFile, serverKeyFile),
		KME:            kme,
		// Only the api source has a daemon fetch route, so the posture this
		// function can build always names api as its source.
		Source: string(conf.QKDSourceAPI),
	}, nil
}

// qkdConsumedIDPath is the consumed-ID store's backing file, beside the
// daemon's own state files (the first of the status socket, the evidence file,
// and the server key file that names a path): the store survives a restart, so
// a replayed key ID is refused across sessions. The daemon's start-up already
// requires a server key file, so this always names a directory; an empty
// result is refused by the runner's option validation by name.
func qkdConsumedIDPath(statusSocket, evidenceFile, serverKeyFile string) string {
	for _, p := range []string{statusSocket, evidenceFile, serverKeyFile} {
		if p != "" {
			return filepath.Join(filepath.Dir(p), "qkd-consumed.ids")
		}
	}
	return ""
}
