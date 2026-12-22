package deliver

// The payload: which secrets, from where, sealed for the job.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/signing"
)

// sealedPayload is a payload ready to be published.
type sealedPayload struct {
	binding delivery.Binding
	nonce   string // empty for payload format 1
	data    []byte
}

// prepare shows what a verified request gets, asks (unless the approval at
// the start covers it), reads the secrets and seals the payload.
func (d *deliverer) prepare(ctx context.Context, v *verified, req *delivery.Request) (*sealedPayload, error) {
	sources, summary, err := d.review(v, req)
	if err != nil {
		return nil, err
	}
	covered := d.covered != nil && d.covered(v)
	if covered {
		summary += "\n  approved  by your approval at the start"
		// Needs no prompt while the passphrases are kept, so it does not
		// wait for a question about another job.
		d.secretsMu.Lock()
		if !d.unlockedAt.IsZero() {
			defer d.secretsMu.Unlock()
			if q := d.openQuestion(); q != "" {
				summary += "\n\nStill waiting for your answer: " + q + " [y/N]"
			}
			d.logf("%s", summary)
			return d.seal(ctx, v, req, sources)
		}
		d.secretsMu.Unlock()
	}

	d.askMu.Lock()
	defer d.askMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.logf("%s", summary)
	if !covered {
		if err := d.confirmJob(ctx, v, req.Secrets); err != nil {
			return nil, err
		}
	}
	d.secretsMu.Lock()
	defer d.secretsMu.Unlock()
	if d.covered != nil && d.unlockedAt.IsZero() {
		// Forgotten after --keep-unlocked: this job asks for them again.
		d.unlockedAt = d.now()
	}
	return d.seal(ctx, v, req, sources)
}

// review checks a verified request against its profile and the vaults, and
// describes what it would get.
func (d *deliverer) review(v *verified, req *delivery.Request) (sources map[string]*localvault.Entry, summary string, err error) {
	claims, job, profile := v.claims, v.job, v.profile
	var denied []string
	for _, s := range req.Secrets {
		if !profile.Allows(s) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return nil, "", fmt.Errorf("profile [%s] does not allow %s", profile.Name, strings.Join(denied, ", "))
	}

	sources, err = d.plan(req.Secrets)
	if err != nil {
		return nil, "", err
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "\n"+format, args...) }

	protected := "not protected"
	if claims.RefProtected == "true" {
		protected = "protected"
	}
	line("Verified: the key belongs to job %q (check run %s) of run %s attempt %s (profile [%s]).", job.Name, claims.CheckRunID, claims.RunID, claims.RunAttempt, profile.Name)
	line("  workflow  %s at %s", claims.WorkflowRef, claims.WorkflowSHA)
	if claims.JobWorkflowRef != "" && claims.JobWorkflowRef != claims.WorkflowRef {
		line("  job from  %s", claims.JobWorkflowRef)
	}
	line("  ref       %s (%s, %s), event %s, by %s", claims.Ref, claims.RefType, protected, claims.EventName, claims.Actor)
	line("  env       %s", claims.Environment)
	line("  secrets   %s", strings.Join(req.Secrets, ", "))
	for _, name := range req.Secrets {
		if e := sources[name]; e != nil {
			line("  local     %s from local vault %s (its command runs after you confirm)", name, e.Vault.Name)
		}
	}
	if delivery.PayloadFormatFor(req.Format) < 2 {
		line("  warning   this job runs an older receive action (request format %d), which does not check\n"+
			"            who delivered; update gesellix/placet/receive in the workflow", req.Format)
	}
	return sources, b.String(), nil
}

// seal reads the requested secrets and seals them for the job. Called under
// secretsMu.
func (d *deliverer) seal(ctx context.Context, v *verified, req *delivery.Request, sources map[string]*localvault.Entry) (*sealedPayload, error) {
	claims, format := v.claims, delivery.PayloadFormatFor(req.Format)
	payload := delivery.Payload{
		Binding: delivery.Binding{RunID: claims.RunID, RunAttempt: claims.RunAttempt, CheckRunID: claims.CheckRunID},
		Secrets: map[string][]byte{},
	}
	var signer *signing.Signer
	if format >= 2 {
		if d.Signer == nil {
			return nil, errors.New("signing the payload needs the maintainer's signing key")
		}
		s, err := d.Signer()
		if err != nil {
			return nil, err
		}
		signer = &s
		payload.Repository = claims.Repository
		if payload.Nonce, err = delivery.NewNonce(); err != nil {
			return nil, err
		}
	}
	// Wipe every value once it is sealed, or when something fails.
	defer func() {
		for _, v := range payload.Secrets {
			clear(v)
		}
	}()
	for _, name := range req.Secrets {
		value, err := d.secret(ctx, name, sources[name])
		if err != nil {
			return nil, err
		}
		payload.Secrets[name] = value
	}
	sealed, err := delivery.Seal(payload, req.Recipient, format, signer)
	if err != nil {
		return nil, err
	}
	return &sealedPayload{binding: payload.Binding, nonce: payload.Nonce, data: sealed}, nil
}

// plan decides where each requested secret comes from, before anything is
// asked or run: the repository vault or exactly one local vault. A name
// that exists in several vaults, or in none, is refused. The result holds
// the local entry of every secret that comes from a local vault.
func (d *deliverer) plan(names []string) (map[string]*localvault.Entry, error) {
	sources := map[string]*localvault.Entry{}
	for _, name := range names {
		var where []string
		inRepo, err := d.Vault.Has(name)
		if err != nil {
			return nil, err
		}
		if inRepo {
			where = append(where, "the repository vault")
		}
		locals := d.Local.Find(name)
		for _, e := range locals {
			where = append(where, "local vault "+e.Vault.Name)
		}
		switch {
		case len(where) == 0:
			return nil, noVaultError{name}
		case len(where) > 1:
			return nil, fmt.Errorf("secret %q is in more than one vault: %s (remove it from all but one, nothing was delivered)", name, strings.Join(where, ", "))
		}
		if len(locals) == 1 {
			e := locals[0]
			sources[name] = &e
		}
	}
	return sources, nil
}

// noVaultError: a secret that neither the repository vault nor a local
// vault has.
type noVaultError struct{ name string }

func (e noVaultError) Error() string {
	return fmt.Sprintf("secret %q is in no vault (neither the repository vault nor a local vault)", e.name)
}

// secret returns the value, from the local vault entry if there is one. The
// identity is unlocked only when a secret comes from the repository vault.
func (d *deliverer) secret(ctx context.Context, name string, local *localvault.Entry) ([]byte, error) {
	if local != nil {
		if d.Commands == nil {
			return nil, errors.New("local vaults need a command runner")
		}
		return d.Commands.Get(ctx, local.Vault, local.Secret)
	}
	id, err := d.Identity()
	if err != nil {
		return nil, err
	}
	e, err := d.Vault.Get(name, id, d.Maintainers)
	if err != nil {
		return nil, err
	}
	return e.Value, nil
}
