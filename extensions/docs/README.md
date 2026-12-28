# @reethikarr/cert-inspect

Inspect X.509 certificates and prepare certificate requests, without
touching a CA or a private key.

| Type | What it does |
|---|---|
| `@reethikarr/cert-inspect` | Parses one PEM certificate: subject, issuer, validity, SANs (including SPIFFE URIs), CA flag, fingerprint, days to expiry. |
| `@reethikarr/cert-request` | Validates a request and records a PowerShell command that runs *your* issuing script. It never runs it. |
| `@reethikarr/cert-expiry` | Report that classifies the inspected certificate by expiry urgency. |

## Inspect a certificate

```bash
swamp behavior create @reethikarr/cert-inspect my-inspect
swamp behavior run my-inspect inspect --input pem="$(cat server.pem)"
```

Input is public certificate text only, capped at 100000 characters.

## Prepare an issue command

`cert-request` has no built-in URL or template names. Set them as global
arguments, and keep the real values in a swamp vault:

```bash
swamp vault put default CERT_SCRIPT_URL   # https URL of your issuing script
swamp vault put default CERT_TEMPLATES    # comma-separated template names
swamp vault put default CERT_DEFAULT_TEMPLATE

swamp behavior create @reethikarr/cert-request my-request \
  --global-arg 'scriptUrl=${{ vault.get("default", "CERT_SCRIPT_URL") }}' \
  --global-arg 'templates=${{ vault.get("default", "CERT_TEMPLATES") }}' \
  --global-arg 'defaultTemplate=${{ vault.get("default", "CERT_DEFAULT_TEMPLATE") }}'

swamp behavior run my-request build_command \
  --input cn=app.example.test --input 'sans=["a.example.test"]'
```

The recorded command takes the form `-cn`, `-template`, `-sans`, and adds
`-confirm` for a wildcard name. Names are checked against an allowlist
before they reach the command line.

## Security

- No credentials, and no private keys are accepted.
- Nothing is executed or sent over the network.
- Script URL must be `https`, and every name is validated.
