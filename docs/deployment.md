# Deployment

The deployment workflow installs one standalone relay on `supaterm-relay`, an [exe.dev](https://exe.dev) machine in London. It serves Supaterm at `wss://relay.supaterm.com` and Supacode builds at `wss://relay.supacode.sh`, so hosts and clients on either hostname share one set of registrations.

Both hostnames are DNS-only Cloudflare CNAMEs to `supaterm-relay.exe.xyz`, each registered with `ssh exe.dev domain add supaterm-relay <hostname>`; exe.dev manages their TLS certificates. Keep Cloudflare proxying off for these records, as required by [exe.dev's custom-domain setup](https://exe.dev/docs/cnames). `supaterm-relay.exe.xyz` has no AAAA record, so clients on IPv6-only networks reach the relay only through NAT64.

The [service unit](../deploy/supaterm-relay.service) binds protocol traffic to `127.0.0.1:8080` and private health and detailed metrics to `127.0.0.1:9090`. The exe.dev proxy forwards the public HTTPS endpoint to port 8080 (`ssh exe.dev share port supaterm-relay 8080`, then `ssh exe.dev share set-public supaterm-relay`). It reaches the relay over loopback and appends the visitor's address to `X-Forwarded-For`, which the relay's per-network quotas count.

Public `/metrics` contains aggregate counters. The public [`/dashboard/`](https://relay.supaterm.com/dashboard/) refreshes those counters every two seconds and adds throughput, process CPU, the machine's load average and memory, and the process start time. Host traffic details stay on the private listener, which exe.dev serves on port 9090 only to signed-in users with access to the machine.

The machine runs exe.dev's Ubuntu 24.04 image with 2 GiB of memory, the least exe.dev allocates. Every machine on the account draws CPU and outbound transfer from one plan allowance, and [exe.dev bills](https://exe.dev/pricing) transfer beyond it. Apply package updates by hand over SSH; the image masks unattended upgrades.

Code changes pushed to `main` run [the deployment workflow](../.github/workflows/deploy.yml). Its smoke exchanges register hosts through `relay.supaterm.com` and connect clients through each hostname, and fail unless both reach the same relay. Restarting the relay closes its sockets, so hosts and clients must reconnect. Each relay instance owns its authenticated registrations and pairs in memory; distributing an endpoint's sockets across independent instances is unsupported.

The [installer](../deploy/install-relay.sh) installs the binary and unit, restarts the service, and enables it once the private health check passes.

A single relay has one failure domain; this deployment does not implement automatic failover.
