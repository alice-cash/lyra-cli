use std::env;
use std::os::unix::fs::PermissionsExt;
 
use crate::strings;
 
/// True if an executable file called `name` is in one of the PATH folders.
fn installed(name: &str) -> bool {
    let path = env::var_os("PATH").unwrap_or_default();
    env::split_paths(&path).any(|dir| {
        dir.join(name)
            .metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}
 
/// Prints one line per program. Returns false if any is missing.
pub fn run() -> bool {
    let mut all_found = true;
    for name in strings::REQUIRED_PROGRAMS {
        let found = installed(name);
        println!("{}", strings::program_status(name, found));
        all_found &= found;
    }
    all_found
}
 