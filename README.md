# tee-fprintd

A drop-in for fprintd on laptops whose fingerprint sensor sits behind a
trusted execution environment. It serves fprintd's D-Bus API
(`net.reactivated.Fprint`), so `pam_fprintd`, GDM, GNOME Settings and the
`fprintd-*` tools work unchanged.

The supported sensor is the FocalTech match-on-chip sensor found on
Snapdragon laptops, driven through its QSEE trusted application. The sensor's
SPI bus belongs to the secure world: this daemon never sees an image, it only
asks the application to capture, enrol and match.

## Requirements

- The `focaltech_fp` misc device (`drivers/misc/focaltech-fp.c`), exposing
  the trusted application's name in `firmware_name`.
- A QSEECOM TEE driver, as `/dev/teeN` with implementation id 5.
- The trusted application already loaded, and its storage served, by a
  separate supplicant. Loading it is privileged and is not done here.

tee-fprintd takes the `net.reactivated.Fprint` bus name, so it replaces
fprintd rather than running beside it.

## Installing

### NixOS

```nix
{
  inputs.tee-fprintd.url = "github:…/tee-fprintd";
  outputs = { nixpkgs, tee-fprintd, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      modules = [
        tee-fprintd.nixosModules.default
        { services.tee-fprintd.enable = true; }
      ];
    };
  };
}
```

The module enables `services.fprintd` with this daemon in place of fprintd's
package, so PAM and GDM fingerprint login are set up the usual NixOS way.
Don't also set `services.fprintd.package`.

### Elsewhere

```sh
cargo build --release
install -Dm755 target/release/tee-fprintd /usr/libexec/tee-fprintd
for f in data/*; do sed "s|@bindir@|/usr/libexec|" "$f" > "/tmp/${f#data/}"; done
install -Dm644 /tmp/net.reactivated.Fprint.conf -t /usr/share/dbus-1/system.d/
install -Dm644 /tmp/net.reactivated.Fprint.service -t /usr/share/dbus-1/system-services/
install -Dm644 /tmp/net.reactivated.fprint.device.policy -t /usr/share/polkit-1/actions/
install -Dm644 /tmp/tee-fprintd.service -t /usr/lib/systemd/system/
```

Uninstall fprintd's daemon first: its D-Bus service file claims the same name.
Keep `pam_fprintd` and the `fprintd-*` clients.

## Security

The trusted application normally refuses to enrol a finger without a token
from Android's Gatekeeper, which nothing on Linux can produce, so that check
is turned off in the configuration the daemon sends it. Anything that can open
a session on the application can therefore enrol. The daemon's polkit checks
are what stands in for it, and they use fprintd's actions and defaults:

| Action | Allows | Default for the active session |
|---|---|---|
| `net.reactivated.fprint.device.verify` | claiming, listing, verifying | yes |
| `net.reactivated.fprint.device.enroll` | enrolling, deleting | the user's password |
| `net.reactivated.fprint.device.setusername` | acting on another user | an admin's password |

Root is always allowed. A verification only matches a finger enrolled by the
claiming user (and only the named finger, unless it asked for `any`): the
application matches against every stored template, so the daemon checks what
it matched against its own record of who enrolled what.

That record lives in `/var/lib/tee-fprintd/prints`, readable by root only.

## Configuration

The application is sent a JSON configuration on every start. The built-in one
fits the FT9362 on the machines this was developed on. A board that needs
different values can supply `/etc/focaltech/ff_config.json` instead; keep
`max_enrolling_samples` at 12, which the enrolment progress is scaled to.

## Debugging

Set `TEE_FPRINTD_DEBUG=1` in the service's environment to log every event and
the trusted application's own log output.

With the daemon stopped, the binary also drives the sensor directly:

```sh
sudo systemctl stop tee-fprintd
sudo TEE_FPRINTD_DEBUG=1 tee-fprintd enroll
sudo tee-fprintd identify
sudo tee-fprintd list
sudo tee-fprintd delete <id>
```

## Development

```sh
nix develop
cargo test          # needs dbus-daemon on PATH; the dev shell has it
nix flake check     # also builds the package and runs a NixOS VM test
```

The daemon tests run it end to end on a private bus, with a fake polkit, a
fake logind and a scripted sensor.

## Limitations

- `finger-present` and `finger-needed` always read false.
- Enrolling a finger that is already enrolled, by anyone, is not detected.
- All users' templates share one group in the application. With five
  fingers enrolled it is configured (`max_enrolling_fingers`) to refuse more.
- While polkit waits for a password, the daemon answers no other client.

## Licence

LGPL-2.1-or-later. The protocol code is a port of the `focaltechqsee`
libfprint driver.
