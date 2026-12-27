//! Write the synthetic two-host run root to disk.
//!
//! Usage: `write_run <dir>`. Writes what `oxl_fixtures::two_hosts_logons`
//! builds (WS01 and SRV01, with logons) into `<dir>`, which is created, and
//! prints the run root's path. The walkthrough's tests load it, so that no run
//! output is checked in.

fn main() {
    let mut args = std::env::args_os().skip(1);
    let (Some(dir), None) = (args.next(), args.next()) else {
        eprintln!("usage: write_run <dir>");
        std::process::exit(2);
    };
    let dir = std::path::Path::new(&dir);
    if let Err(e) = std::fs::create_dir_all(dir) {
        eprintln!("write_run: {}: {e}", dir.display());
        std::process::exit(1);
    }
    println!("{}", oxl_fixtures::two_hosts_logons(dir).display());
}
