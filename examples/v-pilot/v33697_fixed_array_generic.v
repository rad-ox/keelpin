module main

// Real V 0.5.3 -gc none LSan probe for vlang/v#33697:
// fixed array `[4]u8` embedded directly by value inside a generic struct
// promotes on method/init under -gc none without matching free.

struct FixedBuf {
mut:
	data [4]u8
}

struct GenericBoxWorkaround[T] {
mut:
	state &FixedBuf = unsafe { nil }
	tag   T
}

fn new_box_workaround[T](tag T) GenericBoxWorkaround[T] {
	return GenericBoxWorkaround[T]{
		state: &FixedBuf{
			data: [u8(1), 2, 3, 4]!
		}
		tag:   tag
	}
}

fn (mut b GenericBoxWorkaround[T]) destroy() {
	if b.state != unsafe { nil } {
		unsafe { free(b.state) }
		b.state = unsafe { nil }
	}
}

struct GenericBoxDirect[T] {
mut:
	data [4]u8
	tag  T
}

fn (mut b GenericBoxDirect[T]) bump() u8 {
	b.data[0]++
	return b.data[0]
}

fn (mut b GenericBoxDirect[T]) destroy() {}

fn main() {
	$if workaround_33697 ? {
		mut b := new_box_workaround[int](7)
		defer {
			b.destroy()
		}
		b.state.data[0]++
		if b.state.data[0] != 2 || b.tag != 7 {
			exit(1)
		}
	} $else {
		mut b := GenericBoxDirect[int]{
			data: [u8(1), 2, 3, 4]!
			tag:  7
		}
		defer {
			b.destroy()
		}
		if b.bump() != 2 || b.tag != 7 {
			exit(1)
		}
	}
	println('v33697:ok')
}
