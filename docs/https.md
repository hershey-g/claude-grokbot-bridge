# Get an https address

Grok Bot runs somewhere else, so it needs an https address to reach your machine. The simplest safe way is a
tunnel: a small program on your machine that connects outward. You open no port in your firewall.

Setup prints the two local ports. These pages use the usual ones:

| Path on your address | Goes to | Needed for |
|---|---|---|
| `/mcp` | `http://127.0.0.1:8765` | Grok Bot reading your sessions |
| `/api/reply/` | `http://127.0.0.1:8791` | bots answering Claude |

Send only these two paths. Never send `/mcp` to port 8791: that server is for Claude on your own machine.

## A quick try: temporary address

Install [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/),
then run:

```sh
cloudflared tunnel --url http://127.0.0.1:8765
```

It prints an address that ends in `trycloudflare.com`. In a second terminal:

```sh
./setup.sh --yes --sessions-address https://THE-PRINTED-ADDRESS
```

**This address is new every time cloudflared starts**, and then Grok Bot stops working until you save the
new one here and in Grok Bot. It has no uptime promise. Use it to try things, not to keep.

One temporary tunnel serves one port. For replies, start a second one for port 8791 and save it with
`--replies-address`. While it runs, everything on port 8791 can be reached from outside, still protected by its keys.

## To keep: your own Cloudflare Tunnel

You need a Cloudflare account and a domain on it. Sign in once, in a browser:

```sh
cloudflared tunnel login
cloudflared tunnel create claude-grokbot
cloudflared tunnel route dns claude-grokbot bridge.example.com
```

Write `~/.cloudflared/config.yml` with your own tunnel id and name:

```yaml
tunnel: YOUR-TUNNEL-ID
credentials-file: /home/you/.cloudflared/YOUR-TUNNEL-ID.json
ingress:
  - hostname: bridge.example.com
    path: ^/mcp$
    service: http://127.0.0.1:8765
  - hostname: bridge.example.com
    path: ^/api/reply/
    service: http://127.0.0.1:8791
  - service: http_status:404
```

Check it with `cloudflared tunnel ingress validate`, start it with `cloudflared tunnel run claude-grokbot`,
and see Cloudflare's docs to [run it as a service](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/configure-tunnels/local-management/as-a-service/)
(that step uses sudo). Then:

```sh
./setup.sh --yes --address https://bridge.example.com
./setup.sh doctor
```

## Or a web server you already run

Any reverse proxy with a real certificate works. It must keep the `Host` and `Authorization` headers and
should not log headers or bodies. With [Caddy](https://caddyserver.com/):

```text
bridge.example.com {
    handle /mcp {
        reverse_proxy 127.0.0.1:8765
    }
    handle /api/reply/* {
        reverse_proxy 127.0.0.1:8791
    }
    respond 404
}
```

## Optional: a second lock

If you use Cloudflare Access and your bot can send its service-token headers, put Access in front of
the address, and set `SESSION_BRIDGE_CF_ACCESS_TEAM` and `SESSION_BRIDGE_CF_ACCESS_AUD` in `local.env`. The
sessions server then also checks Cloudflare's signature on every request. The normal key is still needed.
