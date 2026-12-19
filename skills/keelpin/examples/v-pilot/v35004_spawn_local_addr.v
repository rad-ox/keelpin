module main

// Real V 0.5.3 -gc none LSan probe for vlang/v#35004:
// passing `&local` directly to `spawn` silently heap-promotes `local` via
// `memdup` without a matching `free` under `-gc none`.

struct WorkerArg {
mut:
	input  int
	output int
}

fn compute(mut arg WorkerArg) {
	arg.output = arg.input * 2
}

fn run_spawn() int {
	$if workaround_35004 ? {
		mut arg := &WorkerArg{
			input: 21
		}
		defer {
			unsafe { free(arg) }
		}
		t := spawn compute(mut arg)
		t.wait()
		return arg.output
	} $else {
		mut local := WorkerArg{
			input: 21
		}
		t := spawn compute(mut &local)
		t.wait()
		return local.output
	}
}

fn main() {
	if run_spawn() != 42 {
		exit(1)
	}
	println('v35004:ok')
}
