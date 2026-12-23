// package tun opens tun devices for croll: /dev/net/tun on linux, utun on
// macos, wintun on windows. every device it returns also has a Name() string
// method with the interface name. addresses and routes are up to the caller
package tun
