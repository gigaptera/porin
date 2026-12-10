.PHONY: test-swift test-relay check generate-xcode build-mac build-cli build-ios-sim clean

XCCONFIG_FLAGS := $(if $(wildcard Config/Config.xcconfig),-xcconfig Config/Config.xcconfig,)

test-swift:
	swift test --package-path Packages/SharedKit

test-relay:
	node --experimental-strip-types --test Workers/relay/test/relay.test.mjs

check:
	python3 scripts/verify_invariants.py
	swift test --package-path Packages/SharedKit
	node --experimental-strip-types --test Workers/relay/test/relay.test.mjs

generate-xcode:
	xcodegen generate

build-mac: generate-xcode
	xcodebuild -project porin.xcodeproj -scheme MacApp -configuration Debug -destination 'platform=macOS' $(XCCONFIG_FLAGS) CODE_SIGNING_ALLOWED=NO build

build-cli: generate-xcode
	xcodebuild -project porin.xcodeproj -scheme porin -configuration Debug -destination 'platform=macOS' $(XCCONFIG_FLAGS) CODE_SIGNING_ALLOWED=NO build

build-ios-sim: generate-xcode
	xcodebuild -project porin.xcodeproj -scheme iOSApp -configuration Debug -destination 'platform=iOS Simulator,name=iPhone 17,OS=27.0' $(XCCONFIG_FLAGS) CODE_SIGNING_ALLOWED=NO build

clean:
	swift package --package-path Packages/SharedKit clean
