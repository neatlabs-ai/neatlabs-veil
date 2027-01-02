# ◆ VEIL — Network Traffic Exposer

**See which servers your programs talk to, and which of them are known trackers.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

![VEIL, light look](docs/veil-light.png)

![VEIL, dark look](docs/veil.png)
*The same window in its light and dark looks, shown with simulated traffic.*

> **If you used VEIL 3.x, please update and do not rely on its old reports.** It labeled ordinary sites such as
> microsoft.com and reddit.com as trackers, missed real ones, and its globe drew made-up connections.
> [What was wrong](#what-was-wrong-in-3x).

---

## Quick start

```bash
git clone https://github.com/neatlabs-ai/neatlabs-veil.git
cd neatlabs-veil
pip install -r requirements.txt
python main.py
```

Press **START**. For full capture, VEIL needs extra rights:

| System | Full capture |
|---|---|
| Windows | Install [Npcap](https://npcap.com), then run `run_veil.bat` as administrator |
| Linux, macOS | `sudo python main.py` |

Without them, VEIL runs in **limited mode** and a yellow bar says what is missing.

## What you get

- **Known trackers contacted**, with the company, the type, and the program that did it
- **Trackers hidden behind a site's own name** (CNAME cloaking), when the DNS answer shows it
- **Hints**, such as a name containing "telemetry". These are listed apart and never counted as trackers
- **Programs, destinations, companies and DNS queries**, live
- **Alerts** for things worth a look, once each. They are pointers, not proof
- **An exposure score and grade**, but only when enough was visible to be fair
- **A light and a dark look.** Switch with the button at the top right or Ctrl+L. VEIL remembers your choice, and HTML
  reports match it
- **Reports** as HTML, JSON and CSV, each stating what VEIL could not see

## How it names a connection

1. The server name in the TLS hello
2. The DNS answer that gave out the address
3. A reverse lookup through your own DNS server (can be switched off in the Capture menu)

Matching is on whole domains. `t.co` matches `t.co`, not `reddit.com`.

## What leaves your computer

| What | When | Where it goes |
|---|---|---|
| Location lookups | **Off** until you turn them on | ip-api.com, **unencrypted** (its free service has no HTTPS). One entry per internet address you contact |
| Address lookup | Only when you press LOOKUP | ip-api.com, unencrypted |
| AI requests | Only with your own key, when you press an AI button or send a question | OpenAI or Anthropic |
| Reverse name lookups | On, can be switched off | The DNS server your computer already uses |

There is no NEATLABS server. The status bar and every HTML report show how many lookups were sent.

### AI and Privacy Mode

AI is optional. Install the library you use (`pip install "openai>=1.40"` or `pip install "anthropic>=0.30"`), then set
the key in the AI menu, or in `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`. Set `VEIL_MODEL` to use a different model.

**Privacy Mode is on by default.** It replaces private host names, IP addresses, unusual program names, your computer
name and your user name with placeholders, on every AI feature, and puts the real names back in the answer on your
computer. **AI menu > Show What the AI Would Receive** shows the summary before anything is sent.

Still sent with Privacy Mode on: tracker names, well-known company domains, common program names, countries, counts,
sizes and your question. It lowers what you share. It does not make you anonymous.

## What VEIL cannot do

- **It cannot see everything.** Names can be hidden by encrypted DNS, by Encrypted Client Hello, or because the DNS
  answer came before VEIL started. Names inside QUIC are not read.
- **Trackers on a site's own domain**, with no CNAME, look like the site itself.
- **The tracker list is short** (67 domains). "No known trackers seen" does not mean there are none.
- **Limited mode** has no packets, no byte counts and few names.
- **The company list shows who runs the server.** That can be only the hosting company.
- **It does not block anything** and is not a replacement for a firewall or antivirus.
- **The score** counts known trackers by severity, the programs that contacted them, the data exchanged, the number of
  destinations and unencrypted hosts. It is a yardstick, not a measurement of harm.
- The globe's start point is a fixed spot, not your location.

## What was wrong in 3.x

- Any name *containing* a tracker's letters was flagged. `t.co` is inside `microsoft.com`, `reddit.com` and `target.com`.
- Names came from reverse lookups only, so a real visit to Google Analytics found no tracker.
- The globe drew random connections, about one in five marked as trackers, even with capture stopped.
- Privacy Mode said host names were hidden. Only IPv4 addresses were, and two AI features skipped it entirely.
- Every address contacted went to ip-api.com unencrypted, by default, while the HTML report said no data was sent.
- IPv6 was ignored. Limited mode reported zero bytes as if it had measured them.
- "Is VPN" and "Is Tor" always said No, because nothing checked.
- The default OpenAI model has since been shut off by OpenAI.

## Tests

```bash
python -m unittest discover -s tests
```

They run offline on Windows, macOS and Linux for every change.

## Use it properly

Capture traffic only on networks you own or have permission to monitor.

## License and credits

MIT, see [LICENSE](LICENSE). Built by [NEATLABS™](https://neatlabs.ai) (Security 360, LLC), a Veteran-Owned Small
Business.
