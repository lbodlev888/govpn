module github.com/lbodlev888/govpn

go 1.27.0

require (
	github.com/jackpal/gateway v1.2.0
	github.com/songgao/water v0.0.0-20200317203138-2b4b6d7c09d8
	github.com/vishvananda/netlink v1.3.1
	github.com/zeebo/blake3 v0.3.0
	golang.org/x/crypto v0.53.0
)

require (
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/songgao/water => github.com/lbodlev888/water v0.0.2-0.20260712213340-e18a986cac0b
