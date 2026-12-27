# atrwall-server

Protects a Linux server on AWS or Google Cloud against the usual ways in and the usual next steps after a break-in.

```
Internet ─► cloud edge (DDoS) ─► firewall: listed ports only ─► your app
you ─► Session Manager / IAP ─► SSH: keys only                    │
                                      cloud credentials: root only ┘ ✗
```

| Attack | Protection |
|---|---|
| Port scans, exposed databases | Only the ports you list are reachable, **including ports published by Docker** |
| SSH password guessing, stolen passwords | Keys only, no root login, no agent forwarding |
| Hacked app steals cloud credentials | Only root and users you name reach the metadata service |
| Hacked app calls home | Optional limit on outbound ports |
| One process reads another one's memory | Kernel settings |

It does not stop large DDoS attacks, which fill the connection before they reach the server. Use Cloudflare, AWS Shield or Cloud Armor. It does not detect intruders or patch software either.

One Python file, standard library only, for systemd distributions with nftables. Tested on Ubuntu 24.04. Kubernetes nodes are not supported.

## Use

```sh
sudo apt install nftables
sudo mkdir -p /etc/atrwall
sudo cp server.example.json /etc/atrwall/server.json   # then edit it

sudo ./atrwall-server check    # weak spots, changes nothing
sudo ./atrwall-server plan     # what would change, changes nothing
sudo ./atrwall-server apply    # undoes itself after 5 minutes
```

Keep that session open and log in again from a new one. If it works:

```sh
sudo atrwall-server confirm
```

**Built to avoid lockouts.** `apply` refuses if it would cut off your current SSH session or if nobody has a key. Without `confirm`, a timer or a reboot brings the earlier settings back. `sudo atrwall-server undo` removes everything. Never confirm before a new login has worked.

Try it on a test server first, and take a snapshot before using it in production.

## Settings

| Setting | Meaning |
|---|---|
| `inbound` | `port` (`443` or `"8000-8010"`), `protocol` (`tcp` or `udp`), and `from`: addresses, `any`, `google-iap` or `google-lb` |
| `trusted_interfaces` | Interfaces with no limits, such as `tailscale0` or `wg0`. Docker's are included |
| `metadata_users` | Users other than root whose programs need the server's cloud role |
| `metadata_containers` | Let containers use the server's cloud role |
| `outbound_tcp_ports` | `null` for no limit, or a list such as `[443]`. DNS always works |
| `ssh.harden` | `false` leaves SSH alone |
| `ssh.allow_tunnels` | `true` if you reach databases through SSH tunnels |
| `ssh.two_factor` | `true` if SSH asks for a code, as with OS Login 2FA |

Leave SSH out of `inbound` when you can:

- **AWS:** use Session Manager. It needs no open port.
- **Google Cloud:** use IAP with `{ "port": 22, "from": ["google-iap"] }`.
- **Cloudflare Tunnel:** needs no open port at all, also not for the website. With `outbound_tcp_ports`, add `7844`.

Behind a load balancer, list only its addresses instead of `any`. Otherwise attackers can go around it.

## Good to know

- Your app loses the server's cloud role unless its user is in `metadata_users`. Check this before you confirm. The best setup is an app with its own user and a role with few permissions.
- Set AWS to require metadata tokens too. `check` tells you if it does not.
- Google Cloud's OS Login is not tested yet.
- The cloud's own firewall (security groups, VPC rules) stays necessary. This is a second layer that also covers other machines in the same network.
- Members of the `docker` group are effectively root, so none of this stops them.
