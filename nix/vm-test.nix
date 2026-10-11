# No sensor in the VM: this checks the integration, not the device.
{ self, pkgs }:
pkgs.testers.runNixOSTest {
  name = "tee-fprintd";
  nodes.machine = {
    imports = [ self.nixosModules.default ];
    services.tee-fprintd.enable = true;
    users.users.alice.isNormalUser = true;
  };
  testScript = ''
    machine.wait_for_unit("dbus.service")

    # D-Bus activation starts the daemon through its systemd unit.
    out = machine.succeed(
        "busctl call net.reactivated.Fprint /net/reactivated/Fprint/Manager "
        "net.reactivated.Fprint.Manager GetDevices"
    )
    assert out.strip() == "ao 0", out
    machine.wait_for_unit("tee-fprintd.service")

    out = machine.fail(
        "busctl call net.reactivated.Fprint /net/reactivated/Fprint/Manager "
        "net.reactivated.Fprint.Manager GetDefaultDevice 2>&1"
    )
    assert "NoSuchDevice" in out or "no devices" in out.lower(), out

    # fprintd's own clients talk to it.
    out = machine.fail("fprintd-list alice 2>&1")
    assert "No devices available" in out, out

    # Only root may own the name.
    machine.fail("su alice -c 'busctl --system call org.freedesktop.DBus / org.freedesktop.DBus RequestName su net.reactivated.Fprint 4'")

    # PAM picks up pam_fprintd from the services.fprintd integration.
    machine.succeed("grep -q pam_fprintd.so /etc/pam.d/login")

    machine.succeed("test -d /var/lib/tee-fprintd")
    machine.succeed("stat -c %a /var/lib/tee-fprintd | grep -qx 700")
  '';
}
