module example.com/antguard-fixture/legacy-app

go 1.16

require (
	example.com/antguard-fixture/direct v1.4.2
	example.com/antguard-fixture/renamed v1.0.0
)

exclude example.com/antguard-fixture/transitive-a v1.3.0

replace example.com/antguard-fixture/renamed => example.com/antguard-fixture/renamed-fork v1.0.5

replace example.com/antguard-fixture/vendored-local => ../vendored-local
