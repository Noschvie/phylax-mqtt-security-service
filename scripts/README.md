# Broker setup scripts

Helper scripts for the first migration to Dynamic Security (design, sections 5.1, 5.3 and 6.2). They run on the broker host, not in the Security Service. Tested on an IOTstack test host with Mosquitto 2.1.4 (arm64) on 4.12.2026.

| Script | Purpose |
|---|---|
| `make-pki.sh OUTDIR` | Server CA, Admin CA, broker server certificate (SAN `mosquitto`), `pmss-admin`, `pmss-breakglass-admin`. Output sorted by target: `ca-offline/` (CA keys, move offline), `mosquitto/`, `pmss/`, `breakglass/` (move offline). Validity via `CA_DAYS`/`LEAF_DAYS`, SAN via `SERVER_SAN`. |
| `dynsec-bootstrap.sh WORKDIR COMMANDS` | Offline bootstrap (design 6.2, steps 1–4) in a work directory with the broker's own image (`IMAGE`, default `iotstack-mosquitto:latest`, entrypoint bypassed, `--network none`). Random one-time password for the bootstrap admin, never shown. Checks the output of every `mosquitto_ctrl` command and aborts if the broker generated a default configuration. |
| `dynsec-bootstrap-commands.txt` | Example command list: default-deny, `role_security_manager` with both admins, `role_legacy` with `legacy-shared-user`, `role_healthcheck` with the IOTstack healthcheck user, removal of `dynsec-bootstrap` and role `admin`. |
| `import-pwfile.py PWFILE DYNSEC_JSON USER…` | Step 5: takes over `$7$` hashes from the password file as `encoded_password`, only for existing clients, never for certificate clients or admin identities (`pmss-*`, `dynsec-bootstrap`) or clients with the role `role_security_manager` (assigned directly or through a group); replaces the file atomically (temporary file in the same directory, then rename; owner and mode kept, original untouched on error; if only the final directory sync fails, the file is already replaced and the exit status is 3). |

Typical sequence:

```sh
./make-pki.sh ~/pki
./dynsec-bootstrap.sh ~/dynsec-bootstrap dynsec-bootstrap-commands.txt
sudo python3 import-pwfile.py ~/IOTstack/volumes/mosquitto/pwfile/pwfile \
  ~/dynsec-bootstrap/data/dynamic-security.json legacy-shared-user healthcheck-user
sudo install -o 1883 -g 1883 -m 0600 ~/dynsec-bootstrap/data/dynamic-security.json \
  ~/IOTstack/volumes/mosquitto/data/
```

Private keys never belong in this repository.
