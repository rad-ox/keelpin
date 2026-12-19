module main

// Real V 0.5.3 -gc none LSan probe for vlang/v#33658:
// an unrelated narrow-scalar Result unwrap (`!u8`) beside `defer { o.destroy() }`
// silently heap-promotes local struct `o` via `memdup` and leaks it.

#include <string.h>

fn C.memset(voidptr, int, usize) voidptr

struct Owner {
mut:
	value i32
}

fn (mut o Owner) destroy() {
	unsafe { C.memset(&o.value, 0, sizeof(i32)) }
}

$if workaround_33658 ? {
	fn read_scalar() !u64 {
		return 7
	}
} $else {
	fn read_scalar() !u8 {
		return 7
	}
}

fn run_case() ! {
	mut o := Owner{
		value: 1
	}
	defer {
		o.destroy()
	}
	if read_scalar()! != 7 {
		return error('unexpected')
	}
}

fn main() {
	run_case() or { exit(1) }
	println('v33658:ok')
}
