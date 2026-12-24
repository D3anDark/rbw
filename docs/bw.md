# The `bw` command

`rbw bw` stands in for the official Bitwarden CLI. Scripts and programs that
call `bw`, such as the Bitwarden extension for Raycast, get the same commands,
JSON, error messages and exit codes. It is compared with `bw` 2026.11.2.

```sh
rbw bw config server https://vault.example.com    # self-hosted only
rbw bw login
export BW_SESSION="$(rbw bw unlock --raw)"
rbw bw get password github
rbw bw list items --search mail | jq -r '.[].name'
```

Called through a link named `bw`, `rbw` does the same, so `bw` itself can
point at it:

```sh
ln -s "$(command -v rbw)" ~/.local/bin/bw    # or: alias bw='rbw bw'
```

The packages do not install this link, since `bw` may already be installed.

## Login and session

Like the official CLI, `rbw bw` has its own login. It does not use the login,
the agent or the pinentry of the other `rbw` commands.

`login` and `unlock` print a session key. Pass it in `BW_SESSION` or
`--session`. Without it, a command asks for the master password, or fails with
`Vault is locked.` when `BW_NOINTERACTION=true` is set.

The state is in `rbw-bw.json`, in the directory of the official CLI's
`data.json` or in `BITWARDENCLI_APPDATA_DIR`. The first run takes the server
address from that `data.json`. You must log in again.

To trust a private certificate authority, set `NODE_EXTRA_CA_CERTS`, as for
the official CLI, or add it to the system's trust store.

## Supported commands

Every command and option of the official CLI, except the ones below. Some
notes:

* `login --sso` opens the web vault in the browser and waits for the answer on
  a port from 8065 to 8070. The account needs a master password.
* `import --formats` lists the formats. `import` also reads KeePass databases
  (`keepasskdbx`).
* `completion --shell zsh` completes `bw`. For the other `rbw` commands there is
  `rbw gen-completions`.
* `update` looks for a new version of `rbw`, and `sdk-version` prints the
  version of `rbw`, which does not use the SDK.

## The local API

`rbw bw serve` answers the same HTTP requests as `bw serve`, on
`localhost:8087` unless `--hostname` and `--port` say otherwise.

Anyone who can reach the port can read the unlocked vault. Requests from web
pages, which have an `Origin` header, and requests for an unknown `Host` are
refused, unless `--disable-origin-protection` is given.

## Not supported

These fail with an error that names the command:

* `device-approval`. It is part of the official CLI that has a commercial
  license, so its source cannot be followed here.
* two-step login with anything but an authenticator app, email or a YubiKey
  code. The official CLI does not have the others either.
* `import onepassword` and other formats that sign in to a service instead of
  reading a file. The official CLI refuses them too.
* login for an account without a master password (Key Connector or trusted
  devices)
* new item types: bank accounts, passports and driver's licenses
* `serve --hostname fd+...`, a socket from systemd
* `move` for an item with an attachment from before 2018, which has no key of
  its own

## Differences

* `get totp` does not require Premium.
* `login --apikey` with `BW_NOINTERACTION=true` tells you to run `unlock`. The
  official CLI prints a session key there that does not open the vault.
* `send` also works in two cases where 2026.11.2 fails: a file on Vaultwarden,
  and `send create` with a request that leaves out optional fields.
* The official CLI's internal log lines on stderr are left out.
* The text of `--help` is shorter.
* `report password-health` sorts by name. The official CLI prints the items in
  the order that the server sent them.
* `import` keeps a few values that the official CLI drops or mangles: a second
  user name in Avira and Yoti files, the fields of an identity, a passport and
  a license from 1Password, and the month of a card in Password Boss files in
  time zones east of UTC.
* `serve` answers with 404 to an unknown method, where the official CLI answers
  with 405, and with 400 to an upload without a file, where it answers with
  500.
