# Mediate — mediateluk.com Telegram Bot

A high-speed Telegram bot for the mediateluk.com SMS stats panel. Built for **maximum throughput** via multi-session HTTP parallelism (one captcha solve → 20 concurrent request streams).

**Bot**: [@balsterbbot](https://t.me/balsterbbot)

---

## Features

- **`/login`** — Solves Cloudflare Turnstile via 2Captcha, persistent session (~30 min idle)
- **`/order`** — Single allocation (1 range → 10 numbers)
- **`/order_bulk`** — Multi-range bulk: pick count + ranges → `.txt` file with all numbers
- **`/sall`** — Select ALL 1047 ranges → bot allocates N numbers PER range
- **`/menu`** — Interactive button menu (24 features)
- **24 read-only pages**: `/today`, `/payouts`, `/test_numbers`, `/allocations`, `/past`, `/psms_summary`, etc.

### Speed engineering

- **Multi-session HTTP login**: One Cloudflare captcha solve → up to 20 parallel HTTP-only logins (no extra captcha needed for additional sessions)
- **20 different PHPSESSIDs** unlock true concurrent server processing (PHP normally serializes one session)
- **Measured speedup**: ~13–16x over sequential
- **Connection pooling**: HTTPAdapter with `pool_maxsize=40`, keep-alive enabled
- **Disk-cached ranges**: `ranges_cache.json` allows post-limit bypass without dropdown refresh

### 100/day bypass

When the daily 100-number cap is hit, the website's range dropdown becomes empty. The bot keeps a disk cache of all 1047 ranges and continues POSTing — server still allocates extra numbers per range, confirmed working.

---

## Zero-config deploy

The Telegram bot token is **already baked into `bot.py`**. Override via env var only if you want a different bot.

### Option A — VPS one-liner

```bash
git clone https://github.com/hhh8hqtxzz-byte/Mediate.git
cd Mediate
bash install.sh
python3 bot.py        # foreground test
# OR systemd:
sudo cp mediate.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable mediate
sudo systemctl start mediate
sudo journalctl -u mediate -f
```

### Option B — Render (free tier)

1. Fork this repo
2. Render → New → Worker
3. Connect repo
4. Build: `pip install -r requirements.txt && playwright install --with-deps chromium`
5. Start: `python bot.py`
6. Deploy. Done.

### Option C — Docker (anywhere)

```bash
docker build -t mediate .
docker run -d --restart=always --name mediate mediate
```

---

## Environment variables (all optional)

| Var | Default | Purpose |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | hardcoded in bot.py | Override the bot |
| `MEDIATEL_CONCURRENCY` | `20` | Parallel sessions for `/sall` and `/order_bulk` |
| `MEDIATEL_REQ_DELAY` | `0.0` | Batch delay (seconds) — bump if rate-limited |
| `TWOCAPTCHA_KEY` | hardcoded | 2Captcha API key for Cloudflare solving |
| `MEDIATEL_PROXY` | (none) | HTTP/SOCKS proxy for ALL mediateluk traffic — **required on AWS/datacenter IPs** |

### `MEDIATEL_PROXY` — when do I need it?

Cloudflare aggressively challenges traffic from datacenter IPs (AWS, GCP, Azure, OVH, etc.). Even with a valid 2Captcha Turnstile token, Cloudflare may keep showing the challenge if the IP looks like a bot/datacenter.

**Symptom**: `/login` reports "Still blocked by Cloudflare" after the captcha solve.

**Fix**: Route all traffic through a residential or Cloudflare-friendly proxy:

```bash
# Example: HTTP proxy
export MEDIATEL_PROXY="http://user:pass@proxy.example.com:8080"

# Example: SOCKS5 proxy
export MEDIATEL_PROXY="socks5://user:pass@proxy.example.com:1080"

# Or in systemd service:
Environment="MEDIATEL_PROXY=http://user:pass@host:port"
```

Proxy applies to **both** Playwright login flow and HTTP-only multi-session logins.

**Where to get a working proxy**:
- [Webshare](https://webshare.io), [SmartProxy](https://smartproxy.com), [Bright Data](https://brightdata.com), [Oxylabs](https://oxylabs.io) — residential proxies (recommended)
- Cloudflare-friendly datacenter providers also work

If you're running on a clean VPS with a non-datacenter IP (some Hetzner, OVH, Vultr instances), you may not need a proxy at all.

---

## Commands reference

### Auth
- `/login` — solve captcha + login (~40s, $0.0015 per session)
- `/logout` — clear session
- `/setcreds <user> <pass>` — use a different mediateluk account
- `/status` — show session state (idle time, parallel sessions count)

### Order numbers
- `/order` — interactive: country → range → 10 numbers
- `/order_bulk` — interactive: count → multi-range pick → `.txt` file
- `/sall` — interactive: count per range → all 1047 ranges → `.txt` file

### Read-only stats (all pure HTTP, fast)
`/today`, `/payouts`, `/test_numbers`, `/allocations`, `/past`, `/psms_summary`, `/psms_details`, `/psms_statements`, `/sender_ids`, `/sms_test`, `/clients`, `/ranges`, `/apps`, `/last10min`, `/dlrs`, `/incomings`, `/blacklisted`, `/used_today`, …

Type `/menu` for a clickable interactive list.

---

## File layout

```
bot.py                  # Main bot (~2100 lines, all logic)
requirements.txt        # Python deps
ranges_cache.json       # 1047 ranges disk cache (for bypass)
Procfile                # Render/Heroku worker definition
runtime.txt             # Python 3.11
mediate.service         # systemd unit file
install.sh              # One-shot Ubuntu installer
Dockerfile              # Container image
```

---

## Costs (per `/login`)

- 2Captcha: $0.0015 per Cloudflare Turnstile solve
- That's it. Subsequent allocations are free HTTP requests.

## Performance

| Workload | Sequential | Multi-session (20 parallel) |
|---|---|---|
| 1 GET | 2.6s | 2.6s |
| 10 GETs | 28s | ~3s |
| `/sall` 1047 ranges × 1 req | ~45 min | ~3 min |
| `/sall` 1047 ranges × 5 req | ~3.5 h | ~12 min |

---

## Notes

- Bot is **lazy** — no background login. Captcha solved only when user calls `/login`.
- Session expires after 30 min idle. Bot tells you to `/login` again.
- Each user's Telegram chat has its own isolated `UserSession` instance.

---

## License

MIT
