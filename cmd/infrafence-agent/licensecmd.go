package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
)

// "infrafence-agent license": the offline licence of an air-gapped
// Enterprise install (internal/airgap/licence.go).
//
//	license install <file>   verify it and install it (airgap.LicencePath)
//	license show [--json]    the licence installed, checked now
//	license issue ...        sign a licence (InfraFence, on its own machine)
//	license keygen --out <prefix>
//
// The licence gates the import of new lists and signatures from bundles on
// a standalone agent, and the start of the peer mesh on any agent (feature
// "mesh", mesh.go); protection never depends on it.

// licenceWarnDays: the status warns this many days before the expiry.
const licenceWarnDays = 30

func cmdLicense(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, licenseUsage)
		os.Exit(2)
	}
	var err error
	code := 1
	switch args[0] {
	case "install":
		err = licenseInstallCmd(args[1:], os.Stdout)
	case "show":
		code, err = licenseShowCmd(args[1:], os.Stdout)
		if err == nil {
			os.Exit(code)
		}
	case "issue":
		err = licenseIssueCmd(args[1:], os.Stdout)
	case "keygen":
		err = keygenCmd("license", args[1:], os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, licenseUsage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "infrafence-agent license %s: %v\n", args[0], err)
		os.Exit(code)
	}
}

const licenseUsage = `usage:
  infrafence-agent license install <file>
  infrafence-agent license show [--json]
  infrafence-agent license issue --key <private key file> --org <name> --id <licence id> [--servers N]
        [--features mesh,airgapped,enterprise] (--days N | --expires YYYY-MM-DD) --out <file>
  infrafence-agent license keygen --out <prefix>`

func licenseInstallCmd(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("one licence file expected\n" + licenseUsage)
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	f.Close()
	if err != nil {
		return err
	}
	st := airgap.CheckLicenceData(data, trustedLicenceKeys(), bundleNow())
	if !st.Valid {
		return fmt.Errorf("licence not installed: %s", st.Problem)
	}
	if err := airgap.WriteFileAtomic(airgap.LicencePath, data, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "Licence installed in %s.\n", airgap.LicencePath)
	printLicence(out, st)
	if cfg, err := bundleConfig(); err == nil && (cfg == nil || !cfg.Standalone) {
		fmt.Fprintln(out, "Note: this agent is not standalone; agents connected to the dashboard use a licence only for the peer mesh.")
	}
	return nil
}

func licenseShowCmd(args []string, out io.Writer) (int, error) {
	asJSON := false
	for _, a := range args {
		switch a {
		case "--json", "-json":
			asJSON = true
		default:
			return 2, fmt.Errorf("unknown option %q\n%s", a, licenseUsage)
		}
	}
	st := airgap.CheckLicence(airgap.LicencePath, trustedLicenceKeys(), bundleNow())
	code := 0
	if !st.Valid {
		code = 1
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(licenceStatusOf(st))
		return code, nil
	}
	printLicence(out, st)
	return code, nil
}

func printLicence(out io.Writer, st airgap.LicenceStatus) {
	if st.Licence == nil {
		fmt.Fprintf(out, "Licence: none valid (%s)\n", st.Problem)
		return
	}
	l := st.Licence
	state := "VALID"
	if !st.Valid {
		state = "NOT VALID: " + st.Problem
	}
	fmt.Fprintf(out, "Licence %s for %s: %s\n", l.LicenceID, l.Org, state)
	fmt.Fprintf(out, "  Servers:  %d\n", l.Servers)
	feats := "none"
	if len(l.Features) > 0 {
		feats = strings.Join(l.Features, ", ")
	}
	fmt.Fprintf(out, "  Features: %s\n", feats)
	meshText := "no"
	if l.Has(airgap.FeatureMesh) {
		meshText = "yes"
	}
	fmt.Fprintf(out, "  Mesh:     %s\n", meshText)
	fmt.Fprintf(out, "  Issued:   %s\n", l.IssuedAt.UTC().Format("2006-01-02"))
	fmt.Fprintf(out, "  Expires:  %s (%s)\n", l.ExpiresAt.UTC().Format("2006-01-02"), daysLeftText(st.DaysLeft))
}

func daysLeftText(d int) string {
	switch {
	case d < 0:
		return fmt.Sprintf("expired %d day(s) ago", -d)
	case d == 0:
		return "expires today"
	default:
		return fmt.Sprintf("%d day(s) left", d)
	}
}

func licenseIssueCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("license issue", flag.ContinueOnError)
	keyPath := fs.String("key", "", "Ed25519 licence private key file")
	org := fs.String("org", "", "organization")
	id := fs.String("id", "", "licence id")
	servers := fs.Int("servers", 0, "number of servers")
	features := fs.String("features", "", "comma-separated features: "+strings.Join(airgap.KnownFeatures, ", "))
	days := fs.Int("days", 0, "valid for this many days from now")
	expires := fs.String("expires", "", "valid until this date (YYYY-MM-DD, UTC end of day)")
	outPath := fs.String("out", "", "licence file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *outPath == "" || fs.NArg() != 0 {
		return errors.New("--key and --out are required\n" + licenseUsage)
	}
	priv, err := airgap.ReadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	now := bundleNow().UTC()
	l := airgap.Licence{Org: *org, LicenceID: *id, Servers: *servers, IssuedAt: now}
	if l.Features, err = parseFeatures(*features); err != nil {
		return err
	}
	switch {
	case *days > 0 && *expires == "":
		l.ExpiresAt = now.Add(time.Duration(*days) * 24 * time.Hour)
	case *days == 0 && *expires != "":
		t, err := time.Parse("2006-01-02", *expires)
		if err != nil {
			return fmt.Errorf("--expires: %w", err)
		}
		l.ExpiresAt = t.Add(24*time.Hour - time.Second)
	default:
		return errors.New("give --days or --expires")
	}
	data, err := airgap.IssueLicence(priv, l)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*outPath)
		return err
	}
	feats := "none"
	if len(l.Features) > 0 {
		feats = strings.Join(l.Features, ", ")
	}
	fmt.Fprintf(out, "Wrote %s: licence %s for %s, %d server(s), features %s, until %s\n", *outPath, l.LicenceID, l.Org, l.Servers, feats, l.ExpiresAt.Format("2006-01-02"))
	return nil
}

// parseFeatures reads --features: known features only (a typo would issue
// a licence that grants nothing), lower case, each once. "airgap", the
// spelling of the 1.0.54 docs, is "airgapped".
func parseFeatures(s string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "airgap" {
			f = airgap.FeatureAirgapped
		}
		switch {
		case f == "" || slices.Contains(out, f):
		case !slices.Contains(airgap.KnownFeatures, f):
			return nil, fmt.Errorf("--features: unknown feature %q (known: %s)", f, strings.Join(airgap.KnownFeatures, ", "))
		default:
			out = append(out, f)
		}
	}
	return out, nil
}

// licenceStatusOf is the status (and license show --json) view of st.
func licenceStatusOf(st airgap.LicenceStatus) *statusLicence {
	sl := &statusLicence{Valid: st.Valid, Problem: st.Problem}
	if l := st.Licence; l != nil {
		sl.Org, sl.LicenceID, sl.Servers, sl.Features = l.Org, l.LicenceID, l.Servers, l.Features
		sl.ExpiresAt = timePtr(l.ExpiresAt)
		d := st.DaysLeft
		sl.DaysLeft = &d
	}
	return sl
}
