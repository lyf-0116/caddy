package ratelimit

import (
	"strconv"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("rate_limit", parseCaddyfile)
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var handler Handler
	if err := handler.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return &handler, nil
}

// UnmarshalCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	rate_limit [<matcher>] [<events> <window> [<burst>]] {
//	    zone              <name>
//	    key               <placeholder>
//	    events            <n>
//	    window            <duration>
//	    burst             <n>
//	    replicas          <n>
//	    failures          <n>
//	    failure_window    <duration>
//	    block_duration    <duration>
//	    failure_statuses  <codes...>
//	    sweep_interval    <duration>
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name

	inlineArgs := d.RemainingArgs()
	if len(inlineArgs) > 3 {
		return d.ArgErr()
	}
	if len(inlineArgs) > 0 {
		events, err := strconv.Atoi(inlineArgs[0])
		if err != nil || events < 0 {
			return d.Errf("invalid events %q: must be a non-negative integer", inlineArgs[0])
		}
		h.Events = events
	}
	if len(inlineArgs) > 1 {
		window, err := caddy.ParseDuration(inlineArgs[1])
		if err != nil {
			return d.Errf("invalid window %q: %v", inlineArgs[1], err)
		}
		h.Window = caddy.Duration(window)
	}
	if len(inlineArgs) > 2 {
		burst, err := strconv.Atoi(inlineArgs[2])
		if err != nil || burst < 0 {
			return d.Errf("invalid burst %q: must be a non-negative integer", inlineArgs[2])
		}
		h.Burst = burst
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "zone", "name":
			if !d.Args(&h.Zone) || d.NextArg() {
				return d.ArgErr()
			}

		case "key":
			if !d.Args(&h.Key) || d.NextArg() {
				return d.ArgErr()
			}

		case "events":
			value, err := singleIntArg(d)
			if err != nil {
				return err
			}
			h.Events = value

		case "burst":
			value, err := singleIntArg(d)
			if err != nil {
				return err
			}
			h.Burst = value

		case "replicas":
			value, err := singleIntArg(d)
			if err != nil {
				return err
			}
			h.Replicas = value

		case "failures", "max_failures":
			value, err := singleIntArg(d)
			if err != nil {
				return err
			}
			h.MaxFailures = value

		case "window":
			value, err := singleDurationArg(d)
			if err != nil {
				return err
			}
			h.Window = value

		case "failure_window":
			value, err := singleDurationArg(d)
			if err != nil {
				return err
			}
			h.FailureWindow = value

		case "block_duration":
			value, err := singleDurationArg(d)
			if err != nil {
				return err
			}
			h.BlockDuration = value

		case "sweep_interval":
			value, err := singleDurationArg(d)
			if err != nil {
				return err
			}
			h.SweepInterval = value

		case "failure_statuses":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			statuses := make([]int, 0, len(args))
			for _, arg := range args {
				status, err := strconv.Atoi(arg)
				if err != nil || status < 100 || status > 599 {
					return d.Errf("invalid HTTP status code %q", arg)
				}
				statuses = append(statuses, status)
			}
			h.FailureStatuses = statuses

		default:
			return d.Errf("unrecognized subdirective: %s", d.Val())
		}
	}

	return nil
}

func singleIntArg(d *caddyfile.Dispenser) (int, error) {
	var raw string
	if !d.Args(&raw) || d.NextArg() {
		return 0, d.ArgErr()
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, d.Errf("invalid integer %q", raw)
	}
	return value, nil
}

func singleDurationArg(d *caddyfile.Dispenser) (caddy.Duration, error) {
	var raw string
	if !d.Args(&raw) || d.NextArg() {
		return 0, d.ArgErr()
	}
	value, err := caddy.ParseDuration(raw)
	if err != nil {
		return 0, d.Errf("invalid duration %q: %v", raw, err)
	}
	return caddy.Duration(value), nil
}

var _ caddyfile.Unmarshaler = (*Handler)(nil)
