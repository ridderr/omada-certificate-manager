# Omada OC200 Certificate Manager (v2.6)

Automate deployment of an existing Let's Encrypt PEM certificate and private key to a TP-Link Omada OC200 controller using its **internal Web API v2**. Developed and successfully tested on one OC200 installation in December 2026. **Unofficial, community-maintained integration; not a supported public TP-Link API.** Firmware and controller versions may change behavior.

## What it does

1. Reads a local `fullchain.pem` and (with restricted `sudo`) `privkey.pem`.
2. Verifies the key matches the certificate, hostname matches, and certificate is not expired.
3. Compares the local certificate SHA-256 fingerprint to the certificate actually served over HTTPS by the controller.
4. Logs in to the controller Web API, uploads certificate and key if an update is needed, then checks the resulting settings.
5. Re-enables the certificate using a settings PATCH, checks unrelated settings did not change, and verifies the live HTTPS fingerprint.
6. Logs out. No explicit delete or reboot command is sent.

**Important:** Uploading may temporarily set `certificate.enable` to `false`. The script expects this and restores it via PATCH. The controller may assign a new `cerId` during activation. TLS service may be briefly interrupted.

## Requirements

- Linux host (tested on Raspberry Pi) with Python 3, `python3-venv`, `openssl`, `sudo`, and optionally `systemd` for scheduling.
- Python packages: `requests`, `python-dotenv` (see `requirements.txt`).
- Valid Let's Encrypt or other PEM certificate (`fullchain.pem`) and corresponding private key (`privkey.pem`) available **on the host**. Certbot may run in Docker, but host paths must be accessible.
- Reachable controller HTTPS hostname on port 443, with working DNS and a trusted current certificate. TLS verification is **enabled**.
- Omada local-account credentials authorized to manage controller settings.
- A compatible Omada controller API. **Only the original v2.4 code on one OC200 configuration has been verified; v2.5 packaging has not been tested on a live controller; other hardware, firmware and controller versions are untested.**

## Configure (v2.6)

The public release has **no hardcoded personal hostname, OID or certificate paths**. Copy `.env.example` to `~/.config/omada/.env` and edit the following values:

| Key | Description |
| --- | --- |
| `OMADA_HOST` | HTTPS hostname of your controller, matching the certificate |
| `OMADA_OID` | Controller's installation-specific API path identifier |
| `OMADA_CERT` | Absolute host path to `fullchain.pem` |
| `OMADA_KEY` | Absolute host path to `privkey.pem` |
| `OMADA_USER` | Local Omada account |
| `OMADA_PASSWORD` | Local account password |

Find your OID from the path of a request made by your own authenticated controller web interface; do not use another installation's value. The default configuration path is `~/.config/omada/.env`; override it with `OMADA_ENV_FILE=/absolute/path/to/.env` if necessary. The file must have mode `0600`.

## Install (example paths)

The commands below assume Linux user `pi` and the script at `/home/pi/bin/omada-upload.py`. Adapt paths/user to your installation.

```bash
sudo apt update
sudo apt install python3 python3-venv openssl sudo
python3 -m venv /home/pi/.venv/omada
/home/pi/.venv/omada/bin/python -m pip install -r requirements.txt
```

Place the script in `/home/pi/bin/omada-upload.py`, then configure the six keys in `.env` as described above. If Certbot runs in Docker, ensure its certificate directory is bind-mounted or otherwise exposed to the host and that the configured paths point to the host files.

### Credentials

The script expects a private `.env` file with mode `0600`:

```dotenv
OMADA_HOST=omada.example.com
OMADA_OID=your_controller_oid
OMADA_CERT=/etc/letsencrypt/live/example.com/fullchain.pem
OMADA_KEY=/etc/letsencrypt/live/example.com/privkey.pem
OMADA_USER=your_local_controller_username
OMADA_PASSWORD=replace_with_a_secret
```

```bash
mkdir -p /home/pi/.config/omada
chmod 700 /home/pi/.config/omada
cp .env.example /home/pi/.config/omada/.env
# Edit /home/pi/.config/omada/.env locally, then:
chmod 600 /home/pi/.config/omada/.env
```

The file must exist and be readable by the account running the script. Never commit it.

### Private-key access

The script reads the private key using `sudo -n /usr/bin/cat <KEY>`. Configure a narrowly scoped `sudoers` entry using `sudo visudo -f /etc/sudoers.d/omada-cert`, **replacing the example path with the exact absolute `OMADA_KEY` path**:

```sudoers
pi ALL=(root) NOPASSWD: /usr/bin/cat /home/pi/nginx/letsencrypt/live/example.com/privkey.pem
```

Use the least-privileged account and exact path; do not grant unrestricted `sudo cat` or run the whole Python script as root. Validate with `sudo visudo -cf /etc/sudoers.d/omada-cert`. Ensure the private-key path matches `OMADA_KEY` exactly. Avoid printing or copying private-key contents into logs.

## Test safely

```bash
/home/pi/.venv/omada/bin/python /home/pi/bin/omada-upload.py --check --verbose
/home/pi/.venv/omada/bin/python /home/pi/bin/omada-upload.py --dry-run --verbose
```

- `--check`: validates local material and compares HTTPS fingerprints; no controller settings API changes.
- `--dry-run`: also logs in and reads controller settings, then simulates upload IDs and PATCH construction; **does not upload or PATCH**. It does not prove actual upload compatibility.
- `--verbose`: detailed diagnostics; review logs before sharing.
- `--force`: manual forced upload even if the certificates match; cannot be combined with `--check` or `--dry-run`. Use only when necessary.

After both checks succeed, schedule a maintenance window and perform the real update:

```bash
/home/pi/.venv/omada/bin/python /home/pi/bin/omada-upload.py --verbose
```

Confirm the log ends with `SUCCESS: HTTPS en controllerinstellingen gecontroleerd` and `EINDE: Succesvol`. If the certificates already match, normal mode exits with `EINDE: Geen update nodig`.

## Optional systemd automation

Example files are included: `omada-cert.service` and `omada-cert.timer`. **Review and adjust paths and user before installing.**

```bash
sudo cp omada-cert.service omada-cert.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now omada-cert.timer
systemctl list-timers --all omada-cert.timer
sudo systemctl start omada-cert.service
journalctl -u omada-cert.service -n 50 --no-pager
```

The example timer runs daily at 01:05 local time. It checks for a changed certificate; it does **not** renew certificates itself. Arrange separate Certbot renewal and ensure new certificate files are present before the sync runs. `Persistent=true` catches up on missed calendar runs when the timer is activated again.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `ModuleNotFoundError: No module named 'dotenv'` | Run the virtualenv interpreter; install `python-dotenv` from requirements. |
| `Private key niet leesbaar` | Verify host KEY path, sudoers exact-match command, and `sudo -n` permissions. |
| `Certificaat en private key komen niet overeen` | Ensure both files come from the same certificate issuance. |
| `Certificaat hoort niet bij hostnaam` | Check HOST and SAN/wildcard coverage. |
| HTTPS connection or trust error | Check DNS, port 443, server certificate chain, time and hostname. Do not disable TLS verification as a workaround. |
| API login or error code | Confirm local credentials, OID and API compatibility; controller firmware may differ. |
| `Upload-ID of naam wijkt af; PATCH gestopt` | Controller API response/state differs from the tested version. Stop and inspect manually. |
| `HTTPS niet bevestigd; handmatige controle nodig` | Inspect controller settings and live browser certificate; do not blindly repeat forced uploads. |

## Security and compatibility notes

- **Internal API:** endpoints such as `/api/v2/controller/setting` and file-upload routes are not a stability guarantee. Test on your own firmware before relying on automation.
- **Sensitive material:** the script handles the private key in memory and sends it to the controller. Protect host storage, sudoers, credentials and journal access.
- **No automatic rollback:** if an upload or PATCH fails, manual controller recovery may be required. Keep a secure backup and alternative management access.
- **No guarantee of zero downtime:** HTTPS can briefly disconnect during activation.
- **Do not use `--force` in the scheduled service.** Normal operation only uploads when needed and checks certificate recency.
- **`--dry-run` is not an end-to-end integration test.** Validate a real update before enabling unattended operation.
- **Licensing:** add a `LICENSE` file with a license you are authorized to apply before announcing the project as open source.

## Verified result

On 20 December 2026, the original v2.4 installation successfully uploaded and activated a renewed certificate. The live TLS SHA-256 fingerprint matched the local certificate, and the systemd service subsequently detected identical certificates without re-uploading. This is a single-installation test, not a compatibility certification.
The release v2.5 has later been successful tested and therefor released for other.

## Release notes

v2.5 moves installation-specific settings to a protected `.env` file. The certificate upload, PATCH and verification flow is derived from the successfully tested v2.4. The v2.5 release has passed syntax and CLI checks, **not a live controller test**. Verify on your own hardware before unattended operation.

## Improvements

none

## Implemented Improvements

V2.6 - Some messages are still in Dutch, I have to translated these to English in another release (once).

## References

- [Python virtual environments](https://docs.python.org/3/tutorial/venv.html)
- [python-dotenv](https://pypi.org/project/python-dotenv/)
- [systemd timer manual](https://www.freedesktop.org/software/systemd/man/247/systemd.timer.html)
