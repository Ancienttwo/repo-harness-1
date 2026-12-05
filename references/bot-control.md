# Bot Execution Observation

Human owns goals and protected approvals (I1/I2, releases, production deployments). Bots coordinate bounded operations; coding agents implement scoped changes.

## Recover a Lost Response

- Do not resend a task prompt when a response is missing; timeout or silence can follow successful input delivery.
- Inspect the explicit peer terminal first with `hc read <pane>` (`hc ls --json` for live state). Empty scrollback does not prove non-delivery.
- Send only an idempotent status ping or escalate to the operator; never spawn a duplicate writer on the same scope while delivery is unknown.
- Terminal scrollback is observation only, not acceptance proof. Read review and task outcomes from `rh review status` and GitHub PR/CI state bound to the expected HEAD SHA.

## Integration Limits

- Herdr control trusts the local operator socket; never expose it as an unauthenticated remote shell.
- Local MCP sidecar profiles remain loopback-only and enforce explicit path/mutation policies without shell passthrough.
