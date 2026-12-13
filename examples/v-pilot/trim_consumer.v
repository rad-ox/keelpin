module main

fn normalize(label string) string {
	$if compatibility_workaround ? {
		return label.trim(' ').trim_space()
	} $else {
		return label.trim_space()
	}
}

fn main() {
	if normalize(' \tready\r\n ') != 'ready' || normalize(' \t\r\n ') != '' {
		eprintln('label normalization changed')
		exit(42)
	}
	$if compatibility_workaround ? {
		println('present:ready')
	} $else {
		println('absent:ready')
	}
}
