module example.com/antguard-fixture/app

go 1.22.0

toolchain go1.22.4

godebug default=go1.21

require (
	example.com/antguard-fixture/direct v1.4.2
	example.com/antguard-fixture/forked v1.0.0
	example.com/antguard-fixture/legacy v2.3.0+incompatible
	example.com/antguard-fixture/local v0.3.0
	example.com/antguard-fixture/pinned v1.1.0
	example.com/antguard-fixture/pseudo v0.0.0-20240102150405-0123456789ab
)

require (
	example.com/antguard-fixture/indirect-a v0.9.1 // indirect
	example.com/antguard-fixture/indirect-b/v3 v3.0.0-rc.1 // indirect
	example.com/antguard-fixture/pinned-indirect v1.2.0 // indirect
)

// A further block, as left behind by hand edits.
require example.com/antguard-fixture/indirect-c v1.2.4-0.20230101000000-abcdefabcdef // indirect

// The same module twice: minimal version selection keeps the higher one.
require example.com/antguard-fixture/indirect-a v0.8.0 // indirect

exclude example.com/antguard-fixture/direct v1.4.1

replace example.com/antguard-fixture/forked => example.com/antguard-fork/forked v1.0.1-fork.1

replace (
	example.com/antguard-fixture/local => ./local
	example.com/antguard-fixture/pinned => example.com/antguard-fixture/pinned v1.1.2
	example.com/antguard-fixture/pinned v1.0.0 => ./not-required
	example.com/antguard-fixture/pinned v1.1.0 => example.com/antguard-fixture/pinned v1.1.1
	example.com/antguard-fixture/pinned-indirect => example.com/antguard-fixture/pinned-indirect v1.2.1
)

retract v0.1.0 // published by mistake

tool example.com/antguard-fixture/direct/cmd/gen
