// Synthetic consumer file with an unfreed -gc none heap promotion pattern.
fn bad_spawn_addr() {
    local := 1
    spawn worker(&local)
}
