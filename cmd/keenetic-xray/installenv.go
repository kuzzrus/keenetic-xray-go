package main

import "os"

// installEnv is what install.sh and postinst tell the setup of one install
// through the environment. The daemon that postinst starts inherits it, and would
// hand it to the next install.sh, which the bot's update button runs from inside
// the daemon: every update would then set the router up again from the link of the
// first install, over whatever has been configured since.
var installEnv = []string{
	"KEENETIC_XRAY_POSTINST",
	"KEENETIC_XRAY_SETUP_FROM",
	"KEENETIC_XRAY_NO_PROXY0",
	"KEENETIC_XRAY_VARIANT",
	"KEENETIC_XRAY_CORE",
	"KEENETIC_XRAY_CORE_TAG",
	"KEENETIC_XRAY_CORE_FLAVOR",
	"KEENETIC_XRAY_FETCH_PROXY",
}

// dropInstallEnv is the daemon forgetting it. install.sh does the same for the
// daemons from before v0.32.127, which do not.
func dropInstallEnv() {
	for _, name := range installEnv {
		os.Unsetenv(name)
	}
}
