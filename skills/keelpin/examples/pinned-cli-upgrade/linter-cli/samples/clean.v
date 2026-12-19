// Synthetic clean control file that must produce zero diagnostics.
fn clean_heap_arg() {
    arg := &Arg{}
    defer { unsafe { free(arg) } }
    spawn worker(arg)
}
