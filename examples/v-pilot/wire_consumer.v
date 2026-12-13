module main

import pilotwire

fn main() {
	if pilotwire.canonical_path('/accounts') != '/accounts' {
		eprintln('ordinary path changed')
		exit(43)
	}
	// The slash is significant in the consumer's signed wire path.
	wire := pilotwire.canonical_path('/accounts/')
	println(wire)
	if wire != '/accounts/' {
		exit(42)
	}
}
