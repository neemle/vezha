use sysinfo::System;

pub fn refresh_processes(sys: &mut System) {
    sys.refresh_processes();
}
