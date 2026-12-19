// vpnc-script-uofg.js
// Isolated Wintun routing script for UofG Campus VPN + Clash Verge Rev (Mihomo).
// Assigns VPN IPv4 address + metric 9999 route ONLY to the UofG-VPN adapter so
// system traffic and DNS are NOT hijacked; Mihomo routes matched traffic via
// `type: direct` + `interface-name: "UofG-VPN"`.

var accumulatedExitCode = 0;
var ws = WScript.CreateObject("WScript.Shell");
var env = ws.Environment("Process");
var comspec = ws.ExpandEnvironmentStrings("%comspec%");

function echo(msg) {
    WScript.Echo("[vpnc-script-uofg] " + msg);
}

function run(cmd) {
    var fullCmd = comspec + " /C \"" + cmd + "\" 2>&1";
    var oExec = ws.Exec(fullCmd);
    oExec.StdIn.Close();
    var out = oExec.StdOut.ReadAll();
    var code = oExec.ExitCode;
    if (code != 0) {
        echo("Command failed (" + code + "): " + cmd + " -> " + out);
    }
    return code;
}

function runSilent(cmd) {
    var fullCmd = comspec + " /C \"" + cmd + "\" > NUL 2>&1";
    var oExec = ws.Exec(fullCmd);
    oExec.StdIn.Close();
    return oExec.ExitCode;
}

runSilent("chcp 65001");

var reason = env("reason");
var tunIdx = env("TUNIDX");
var tunDev = env("TUNDEV");
var ip4 = env("INTERNAL_IP4_ADDRESS");
var netmask4 = env("INTERNAL_IP4_NETMASK") || "255.255.255.255";
var mtu4 = env("INTERNAL_IP4_MTU");

switch (reason) {
case "pre-init":
    break;

case "connect":
case "reconnect":
    echo("Configuring isolated UofG adapter \"" + tunDev + "\" (idx=" + tunIdx + "), IP=" + ip4 + "/" + netmask4);

    if (mtu4) {
        run("netsh interface ipv4 set subinterface " + tunIdx + " mtu=" + mtu4 + " store=active");
    }

    accumulatedExitCode += run(
        "netsh interface ip set address " + tunIdx + " static " + ip4 + " " + netmask4 + " store=active"
    );

    run("netsh interface ipv4 set interface " + tunIdx + " metric=9999 store=active");
    runSilent("netsh interface ipv4 delete dnsservers " + tunIdx + " all");

    var rc = run("netsh interface ipv4 add route 0.0.0.0/0 interface=" + tunIdx + " metric=9999 store=active");
    if (rc != 0) {
        rc = run("route add 0.0.0.0 mask 0.0.0.0 0.0.0.0 if " + tunIdx + " metric 9999");
        if (rc != 0 && ip4) {
            accumulatedExitCode += run("route add 0.0.0.0 mask 0.0.0.0 " + ip4 + " if " + tunIdx + " metric 9999");
        }
    }
    echo("UofG isolated interface ready (metric=9999, system routes untouched).");
    break;

case "disconnect":
    echo("Cleaning up isolated UofG adapter \"" + tunDev + "\" (idx=" + tunIdx + ")...");
    runSilent("netsh interface ipv4 delete route 0.0.0.0/0 interface=" + tunIdx + " store=active");
    runSilent("route delete 0.0.0.0 mask 0.0.0.0 if " + tunIdx);
    if (ip4) {
        runSilent("netsh interface ipv4 delete address " + tunIdx + " " + ip4 + " gateway=all");
    }
    echo("Cleanup done.");
    break;
}

WScript.Quit(accumulatedExitCode);
